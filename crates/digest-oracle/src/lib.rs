//! Dev-only oracle for `rs-digest`: thin safe wrappers over the system
//! libcrypto.so.3 (OpenSSL 3) and over the original libarchive BLAKE2 C
//! files built by `build.rs`.
#![allow(clippy::missing_safety_doc)]

use std::os::raw::{c_char, c_int, c_uchar, c_uint, c_void};

#[repr(C)]
pub struct EvpMd {
    _p: [u8; 0],
}
#[repr(C)]
pub struct EvpCipher {
    _p: [u8; 0],
}
#[repr(C)]
pub struct EvpCipherCtx {
    _p: [u8; 0],
}

extern "C" {
    fn EVP_md5() -> *const EvpMd;
    fn EVP_sha1() -> *const EvpMd;
    fn EVP_sha224() -> *const EvpMd;
    fn EVP_sha256() -> *const EvpMd;
    fn EVP_sha384() -> *const EvpMd;
    fn EVP_sha512() -> *const EvpMd;
    fn EVP_ripemd160() -> *const EvpMd;
    fn EVP_blake2s256() -> *const EvpMd;
    fn EVP_Digest(
        data: *const c_void,
        count: usize,
        md: *mut c_uchar,
        size: *mut c_uint,
        t: *const EvpMd,
        engine: *mut c_void,
    ) -> c_int;
    fn HMAC(
        md: *const EvpMd,
        key: *const c_void,
        key_len: c_int,
        data: *const c_uchar,
        data_len: usize,
        out: *mut c_uchar,
        out_len: *mut c_uint,
    ) -> *mut c_uchar;
    fn PKCS5_PBKDF2_HMAC(
        pass: *const c_char,
        passlen: c_int,
        salt: *const c_uchar,
        saltlen: c_int,
        iter: c_int,
        digest: *const EvpMd,
        keylen: c_int,
        out: *mut c_uchar,
    ) -> c_int;
    fn EVP_CIPHER_CTX_new() -> *mut EvpCipherCtx;
    fn EVP_CIPHER_CTX_free(c: *mut EvpCipherCtx);
    fn EVP_CIPHER_CTX_set_padding(c: *mut EvpCipherCtx, pad: c_int) -> c_int;
    fn EVP_CipherInit_ex(
        ctx: *mut EvpCipherCtx,
        cipher: *const EvpCipher,
        engine: *mut c_void,
        key: *const c_uchar,
        iv: *const c_uchar,
        enc: c_int,
    ) -> c_int;
    fn EVP_CipherUpdate(
        ctx: *mut EvpCipherCtx,
        out: *mut c_uchar,
        outl: *mut c_int,
        input: *const c_uchar,
        inl: c_int,
    ) -> c_int;
    fn EVP_aes_128_ecb() -> *const EvpCipher;
    fn EVP_aes_192_ecb() -> *const EvpCipher;
    fn EVP_aes_256_ecb() -> *const EvpCipher;
    fn EVP_aes_128_cbc() -> *const EvpCipher;
    fn EVP_aes_192_cbc() -> *const EvpCipher;
    fn EVP_aes_256_cbc() -> *const EvpCipher;
}

#[derive(Clone, Copy, Debug)]
pub enum Alg {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Rmd160,
    Blake2s256,
}

fn md(alg: Alg) -> *const EvpMd {
    // SAFETY: these EVP_* getters take no arguments and return static pointers.
    unsafe {
        match alg {
            Alg::Md5 => EVP_md5(),
            Alg::Sha1 => EVP_sha1(),
            Alg::Sha224 => EVP_sha224(),
            Alg::Sha256 => EVP_sha256(),
            Alg::Sha384 => EVP_sha384(),
            Alg::Sha512 => EVP_sha512(),
            Alg::Rmd160 => EVP_ripemd160(),
            Alg::Blake2s256 => EVP_blake2s256(),
        }
    }
}

/// One-shot digest through libcrypto.
pub fn digest(alg: Alg, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    let mut n: c_uint = 0;
    let m = md(alg);
    assert!(!m.is_null(), "{alg:?} not available in libcrypto");
    // SAFETY: out has 64 bytes (>= EVP_MAX_MD_SIZE for these), data is valid.
    let r = unsafe {
        EVP_Digest(
            data.as_ptr().cast(),
            data.len(),
            out.as_mut_ptr(),
            &mut n,
            m,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(r, 1);
    out.truncate(n as usize);
    out
}

pub fn hmac(alg: Alg, key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    let mut n: c_uint = 0;
    // SAFETY: buffers are valid for the given lengths.
    let r = unsafe {
        HMAC(
            md(alg),
            key.as_ptr().cast(),
            key.len() as c_int,
            data.as_ptr(),
            data.len(),
            out.as_mut_ptr(),
            &mut n,
        )
    };
    assert!(!r.is_null());
    out.truncate(n as usize);
    out
}

pub fn pbkdf2(alg: Alg, pw: &[u8], salt: &[u8], iter: u32, keylen: usize) -> Vec<u8> {
    let mut out = vec![0u8; keylen];
    // SAFETY: buffers are valid for the given lengths.
    let r = unsafe {
        PKCS5_PBKDF2_HMAC(
            pw.as_ptr().cast(),
            pw.len() as c_int,
            salt.as_ptr(),
            salt.len() as c_int,
            iter as c_int,
            md(alg),
            keylen as c_int,
            out.as_mut_ptr(),
        )
    };
    assert_eq!(r, 1);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Ecb,
    Cbc,
}

/// AES with no padding through libcrypto. `iv` is ignored for ECB.
pub fn aes(mode: Mode, encrypt: bool, key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    // SAFETY: standard EVP use; all buffers sized as documented by OpenSSL.
    unsafe {
        let cipher = match (mode, key.len()) {
            (Mode::Ecb, 16) => EVP_aes_128_ecb(),
            (Mode::Ecb, 24) => EVP_aes_192_ecb(),
            (Mode::Ecb, 32) => EVP_aes_256_ecb(),
            (Mode::Cbc, 16) => EVP_aes_128_cbc(),
            (Mode::Cbc, 24) => EVP_aes_192_cbc(),
            (Mode::Cbc, 32) => EVP_aes_256_cbc(),
            _ => panic!("bad key length"),
        };
        let ctx = EVP_CIPHER_CTX_new();
        assert!(!ctx.is_null());
        assert_eq!(
            EVP_CipherInit_ex(
                ctx,
                cipher,
                std::ptr::null_mut(),
                key.as_ptr(),
                iv.as_ptr(),
                c_int::from(encrypt)
            ),
            1
        );
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        let mut out = vec![0u8; data.len() + 32];
        let mut outl: c_int = 0;
        assert_eq!(
            EVP_CipherUpdate(
                ctx,
                out.as_mut_ptr(),
                &mut outl,
                data.as_ptr(),
                data.len() as c_int
            ),
            1
        );
        out.truncate(outl as usize);
        EVP_CIPHER_CTX_free(ctx);
        out
    }
}

// ---- original libarchive BLAKE2 C code ----

/// Opaque, over-aligned and over-sized stand-in for `blake2s_state` /
/// `blake2sp_state` (136 / 1752 bytes on LP64).
#[repr(C, align(16))]
pub struct CState(pub [u64; 256]);

impl CState {
    pub fn new() -> Box<CState> {
        Box::new(CState([0; 256]))
    }
}

impl Default for CState {
    fn default() -> Self {
        CState([0; 256])
    }
}

extern "C" {
    pub fn blake2s_init(s: *mut CState, outlen: usize) -> c_int;
    pub fn blake2s_init_key(
        s: *mut CState,
        outlen: usize,
        key: *const c_void,
        keylen: usize,
    ) -> c_int;
    pub fn blake2s_init_param(s: *mut CState, p: *const c_void) -> c_int;
    pub fn blake2s_update(s: *mut CState, input: *const c_void, inlen: usize) -> c_int;
    pub fn blake2s_final(s: *mut CState, out: *mut c_void, outlen: usize) -> c_int;
    pub fn blake2sp_init(s: *mut CState, outlen: usize) -> c_int;
    pub fn blake2sp_init_key(
        s: *mut CState,
        outlen: usize,
        key: *const c_void,
        keylen: usize,
    ) -> c_int;
    pub fn blake2sp_update(s: *mut CState, input: *const c_void, inlen: usize) -> c_int;
    pub fn blake2sp_final(s: *mut CState, out: *mut c_void, outlen: usize) -> c_int;
    pub fn blake2s(
        out: *mut c_void,
        outlen: usize,
        input: *const c_void,
        inlen: usize,
        key: *const c_void,
        keylen: usize,
    ) -> c_int;
    pub fn blake2sp(
        out: *mut c_void,
        outlen: usize,
        input: *const c_void,
        inlen: usize,
        key: *const c_void,
        keylen: usize,
    ) -> c_int;
}

/// C one-shot BLAKE2s; `None` when the C returns non-zero.
pub fn c_blake2s(outlen: usize, input: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0u8; outlen.max(1)];
    // SAFETY: valid buffers; the C reads inlen/keylen bytes and writes outlen.
    let r = unsafe {
        blake2s(
            out.as_mut_ptr().cast(),
            outlen,
            input.as_ptr().cast(),
            input.len(),
            key.as_ptr().cast(),
            key.len(),
        )
    };
    (r == 0).then(|| {
        out.truncate(outlen);
        out
    })
}

pub fn c_blake2sp(outlen: usize, input: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0u8; outlen.max(1)];
    // SAFETY: as above.
    let r = unsafe {
        blake2sp(
            out.as_mut_ptr().cast(),
            outlen,
            input.as_ptr().cast(),
            input.len(),
            key.as_ptr().cast(),
            key.len(),
        )
    };
    (r == 0).then(|| {
        out.truncate(outlen);
        out
    })
}

/// Streaming C BLAKE2s fed in `chunks`.
pub fn c_blake2s_stream(
    outlen: usize,
    key: &[u8],
    data: &[u8],
    chunks: &[usize],
) -> Option<Vec<u8>> {
    let mut st = CState::new();
    // SAFETY: st is large and aligned enough for blake2s_state.
    unsafe {
        let r = if key.is_empty() {
            blake2s_init(&mut *st, outlen)
        } else {
            blake2s_init_key(&mut *st, outlen, key.as_ptr().cast(), key.len())
        };
        if r != 0 {
            return None;
        }
        feed(data, chunks, |p, n| {
            blake2s_update(&mut *st, p, n);
        });
        let mut out = vec![0u8; outlen];
        (blake2s_final(&mut *st, out.as_mut_ptr().cast(), outlen) == 0).then_some(out)
    }
}

pub fn c_blake2sp_stream(
    outlen: usize,
    key: &[u8],
    data: &[u8],
    chunks: &[usize],
) -> Option<Vec<u8>> {
    let mut st = CState::new();
    // SAFETY: st is large and aligned enough for blake2sp_state.
    unsafe {
        let r = if key.is_empty() {
            blake2sp_init(&mut *st, outlen)
        } else {
            blake2sp_init_key(&mut *st, outlen, key.as_ptr().cast(), key.len())
        };
        if r != 0 {
            return None;
        }
        feed(data, chunks, |p, n| {
            blake2sp_update(&mut *st, p, n);
        });
        let mut out = vec![0u8; outlen];
        (blake2sp_final(&mut *st, out.as_mut_ptr().cast(), outlen) == 0).then_some(out)
    }
}

fn feed(data: &[u8], chunks: &[usize], mut f: impl FnMut(*const c_void, usize)) {
    let mut pos = 0;
    let mut i = 0;
    while pos < data.len() {
        let n = chunks[i % chunks.len()].min(data.len() - pos).max(1);
        f(data[pos..].as_ptr().cast(), n);
        pos += n;
        i += 1;
    }
}

/// Tiny deterministic PRNG (xorshift64*), so test inputs are reproducible.
pub struct Rng(pub u64);

impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    /// Random bytes with a random length in `0..n`.
    pub fn rbytes(&mut self, n: usize) -> Vec<u8> {
        let len = self.below(n);
        self.bytes(len)
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next_u64() >> 24) as u8).collect()
    }
}
