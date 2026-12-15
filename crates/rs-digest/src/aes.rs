//! AES-128/192/256 block cipher with ECB, CBC and the little-endian counter
//! mode WinZip uses. C: libarchive/archive_cryptor.c (`aes_ctr_*`); the
//! block cipher itself is OpenSSL/CommonCrypto/CNG in the C, here a table
//! based implementation.

use std::fmt;

/// Key length other than 16, 24 or 32 bytes (C: `aes_ctr_init` returns -1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidKeyLength;

impl fmt::Display for InvalidKeyLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid AES key length")
    }
}

impl std::error::Error for InvalidKeyLength {}

pub const BLOCK_SIZE: usize = 16;

const fn xtime(x: u8) -> u8 {
    (x << 1) ^ (if x & 0x80 != 0 { 0x1b } else { 0 })
}

const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

const fn gen_sbox() -> [u8; 256] {
    let mut sbox = [0u8; 256];
    let mut p: u8 = 1;
    let mut q: u8 = 1;
    loop {
        p = p ^ (p << 1) ^ (if p & 0x80 != 0 { 0x1b } else { 0 });
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 0x09;
        }
        let x = q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4);
        sbox[p as usize] = x ^ 0x63;
        if p == 1 {
            break;
        }
    }
    sbox[0] = 0x63;
    sbox
}

const SBOX: [u8; 256] = gen_sbox();

const fn gen_inv_sbox() -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        inv[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    inv
}

const INV_SBOX: [u8; 256] = gen_inv_sbox();

const fn gen_te0() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = SBOX[i];
        t[i] = u32::from_be_bytes([gmul(s, 2), s, s, gmul(s, 3)]);
        i += 1;
    }
    t
}

const fn gen_td0() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = INV_SBOX[i];
        t[i] = u32::from_be_bytes([gmul(s, 14), gmul(s, 9), gmul(s, 13), gmul(s, 11)]);
        i += 1;
    }
    t
}

static TE0: [u32; 256] = gen_te0();
static TD0: [u32; 256] = gen_td0();

#[inline(always)]
fn b0(x: u32) -> usize {
    (x >> 24) as usize
}
#[inline(always)]
fn b1(x: u32) -> usize {
    ((x >> 16) & 0xff) as usize
}
#[inline(always)]
fn b2(x: u32) -> usize {
    ((x >> 8) & 0xff) as usize
}
#[inline(always)]
fn b3(x: u32) -> usize {
    (x & 0xff) as usize
}

#[inline(always)]
fn te(i: usize, rot: u32) -> u32 {
    TE0[i].rotate_right(rot)
}
#[inline(always)]
fn td(i: usize, rot: u32) -> u32 {
    TD0[i].rotate_right(rot)
}

fn sub_word(w: u32) -> u32 {
    u32::from_be_bytes([
        SBOX[b0(w)],
        SBOX[b1(w)],
        SBOX[b2(w)],
        SBOX[b3(w)],
    ])
}

/// AES key schedule plus block operations.
#[derive(Clone)]
pub struct Aes {
    enc: [u32; 60],
    dec: [u32; 60],
    rounds: usize,
}

impl Aes {
    /// Expand a 16, 24 or 32 byte key.
    pub fn new(key: &[u8]) -> Result<Aes, InvalidKeyLength> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return Err(InvalidKeyLength),
        };
        let rounds = nk + 6;
        let total = 4 * (rounds + 1);
        let mut enc = [0u32; 60];
        for (w, c) in enc.iter_mut().zip(key.chunks_exact(4)) {
            *w = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        let mut rcon: u8 = 1;
        for i in nk..total {
            let mut t = enc[i - 1];
            if i % nk == 0 {
                t = sub_word(t.rotate_left(8)) ^ (u32::from(rcon) << 24);
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                t = sub_word(t);
            }
            enc[i] = enc[i - nk] ^ t;
        }
        // Equivalent inverse cipher key schedule.
        let mut dec = [0u32; 60];
        for r in 0..=rounds {
            for c in 0..4 {
                let w = enc[4 * (rounds - r) + c];
                dec[4 * r + c] = if r == 0 || r == rounds {
                    w
                } else {
                    td(usize::from(SBOX[b0(w)]), 0)
                        ^ td(usize::from(SBOX[b1(w)]), 8)
                        ^ td(usize::from(SBOX[b2(w)]), 16)
                        ^ td(usize::from(SBOX[b3(w)]), 24)
                };
            }
        }
        Ok(Aes { enc, dec, rounds })
    }

    /// Encrypt one block in place.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let rk = &self.enc;
        let mut s0 = u32::from_be_bytes([block[0], block[1], block[2], block[3]]) ^ rk[0];
        let mut s1 = u32::from_be_bytes([block[4], block[5], block[6], block[7]]) ^ rk[1];
        let mut s2 = u32::from_be_bytes([block[8], block[9], block[10], block[11]]) ^ rk[2];
        let mut s3 = u32::from_be_bytes([block[12], block[13], block[14], block[15]]) ^ rk[3];
        for r in 1..self.rounds {
            let k = &rk[4 * r..4 * r + 4];
            let t0 = te(b0(s0), 0) ^ te(b1(s1), 8) ^ te(b2(s2), 16) ^ te(b3(s3), 24) ^ k[0];
            let t1 = te(b0(s1), 0) ^ te(b1(s2), 8) ^ te(b2(s3), 16) ^ te(b3(s0), 24) ^ k[1];
            let t2 = te(b0(s2), 0) ^ te(b1(s3), 8) ^ te(b2(s0), 16) ^ te(b3(s1), 24) ^ k[2];
            let t3 = te(b0(s3), 0) ^ te(b1(s0), 8) ^ te(b2(s1), 16) ^ te(b3(s2), 24) ^ k[3];
            s0 = t0;
            s1 = t1;
            s2 = t2;
            s3 = t3;
        }
        let k = &rk[4 * self.rounds..4 * self.rounds + 4];
        let o0 = u32::from_be_bytes([
            SBOX[b0(s0)],
            SBOX[b1(s1)],
            SBOX[b2(s2)],
            SBOX[b3(s3)],
        ]) ^ k[0];
        let o1 = u32::from_be_bytes([
            SBOX[b0(s1)],
            SBOX[b1(s2)],
            SBOX[b2(s3)],
            SBOX[b3(s0)],
        ]) ^ k[1];
        let o2 = u32::from_be_bytes([
            SBOX[b0(s2)],
            SBOX[b1(s3)],
            SBOX[b2(s0)],
            SBOX[b3(s1)],
        ]) ^ k[2];
        let o3 = u32::from_be_bytes([
            SBOX[b0(s3)],
            SBOX[b1(s0)],
            SBOX[b2(s1)],
            SBOX[b3(s2)],
        ]) ^ k[3];
        block[0..4].copy_from_slice(&o0.to_be_bytes());
        block[4..8].copy_from_slice(&o1.to_be_bytes());
        block[8..12].copy_from_slice(&o2.to_be_bytes());
        block[12..16].copy_from_slice(&o3.to_be_bytes());
    }

    /// Decrypt one block in place.
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let rk = &self.dec;
        let mut s0 = u32::from_be_bytes([block[0], block[1], block[2], block[3]]) ^ rk[0];
        let mut s1 = u32::from_be_bytes([block[4], block[5], block[6], block[7]]) ^ rk[1];
        let mut s2 = u32::from_be_bytes([block[8], block[9], block[10], block[11]]) ^ rk[2];
        let mut s3 = u32::from_be_bytes([block[12], block[13], block[14], block[15]]) ^ rk[3];
        for r in 1..self.rounds {
            let k = &rk[4 * r..4 * r + 4];
            let t0 = td(b0(s0), 0) ^ td(b1(s3), 8) ^ td(b2(s2), 16) ^ td(b3(s1), 24) ^ k[0];
            let t1 = td(b0(s1), 0) ^ td(b1(s0), 8) ^ td(b2(s3), 16) ^ td(b3(s2), 24) ^ k[1];
            let t2 = td(b0(s2), 0) ^ td(b1(s1), 8) ^ td(b2(s0), 16) ^ td(b3(s3), 24) ^ k[2];
            let t3 = td(b0(s3), 0) ^ td(b1(s2), 8) ^ td(b2(s1), 16) ^ td(b3(s0), 24) ^ k[3];
            s0 = t0;
            s1 = t1;
            s2 = t2;
            s3 = t3;
        }
        let k = &rk[4 * self.rounds..4 * self.rounds + 4];
        let o0 = u32::from_be_bytes([
            INV_SBOX[b0(s0)],
            INV_SBOX[b1(s3)],
            INV_SBOX[b2(s2)],
            INV_SBOX[b3(s1)],
        ]) ^ k[0];
        let o1 = u32::from_be_bytes([
            INV_SBOX[b0(s1)],
            INV_SBOX[b1(s0)],
            INV_SBOX[b2(s3)],
            INV_SBOX[b3(s2)],
        ]) ^ k[1];
        let o2 = u32::from_be_bytes([
            INV_SBOX[b0(s2)],
            INV_SBOX[b1(s1)],
            INV_SBOX[b2(s0)],
            INV_SBOX[b3(s3)],
        ]) ^ k[2];
        let o3 = u32::from_be_bytes([
            INV_SBOX[b0(s3)],
            INV_SBOX[b1(s2)],
            INV_SBOX[b2(s1)],
            INV_SBOX[b3(s0)],
        ]) ^ k[3];
        block[0..4].copy_from_slice(&o0.to_be_bytes());
        block[4..8].copy_from_slice(&o1.to_be_bytes());
        block[8..12].copy_from_slice(&o2.to_be_bytes());
        block[12..16].copy_from_slice(&o3.to_be_bytes());
    }

    /// ECB encrypt `data` in place. Returns false (data untouched) when the
    /// length is not a multiple of 16; no padding is ever added.
    pub fn ecb_encrypt(&self, data: &mut [u8]) -> bool {
        if data.len() % BLOCK_SIZE != 0 {
            return false;
        }
        for chunk in data.chunks_exact_mut(BLOCK_SIZE) {
            if let Ok(b) = <&mut [u8; 16]>::try_from(chunk) {
                self.encrypt_block(b);
            }
        }
        true
    }

    /// ECB decrypt `data` in place (see [`Aes::ecb_encrypt`]).
    pub fn ecb_decrypt(&self, data: &mut [u8]) -> bool {
        if data.len() % BLOCK_SIZE != 0 {
            return false;
        }
        for chunk in data.chunks_exact_mut(BLOCK_SIZE) {
            if let Ok(b) = <&mut [u8; 16]>::try_from(chunk) {
                self.decrypt_block(b);
            }
        }
        true
    }

    /// CBC encrypt in place. `iv` is the chaining value and is updated to
    /// the last ciphertext block so a stream can be processed in pieces.
    /// Returns false (nothing done) if the length is not a multiple of 16.
    pub fn cbc_encrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) -> bool {
        if data.len() % BLOCK_SIZE != 0 {
            return false;
        }
        for chunk in data.chunks_exact_mut(BLOCK_SIZE) {
            if let Ok(b) = <&mut [u8; 16]>::try_from(chunk) {
                for (x, y) in b.iter_mut().zip(iv.iter()) {
                    *x ^= y;
                }
                self.encrypt_block(b);
                *iv = *b;
            }
        }
        true
    }

    /// CBC decrypt in place; `iv` is updated like in [`Aes::cbc_encrypt`].
    pub fn cbc_decrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) -> bool {
        if data.len() % BLOCK_SIZE != 0 {
            return false;
        }
        for chunk in data.chunks_exact_mut(BLOCK_SIZE) {
            if let Ok(b) = <&mut [u8; 16]>::try_from(chunk) {
                let ct = *b;
                self.decrypt_block(b);
                for (x, y) in b.iter_mut().zip(iv.iter()) {
                    *x ^= y;
                }
                *iv = ct;
            }
        }
        true
    }
}

/// WinZip's AES counter mode: the 16 byte counter block starts at zero, is
/// incremented *before* each block as a little-endian integer in its first 8
/// bytes (carry stops at byte 7), and the keystream is `AES_enc(counter)`.
/// C: `aes_ctr_init` / `aes_ctr_update` / `aes_ctr_release`. Encryption and
/// decryption are the same operation.
#[derive(Clone)]
pub struct AesCtrLe {
    aes: Aes,
    nonce: [u8; 16],
    encr_buf: [u8; 16],
    encr_pos: usize,
}

impl AesCtrLe {
    /// C: `aes_ctr_init`.
    pub fn new(key: &[u8]) -> Result<AesCtrLe, InvalidKeyLength> {
        Ok(AesCtrLe {
            aes: Aes::new(key)?,
            nonce: [0; 16],
            encr_buf: [0; 16],
            encr_pos: BLOCK_SIZE,
        })
    }

    fn increase_counter(&mut self) {
        for b in self.nonce.iter_mut().take(8) {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
    }

    fn encrypt_counter(&mut self) {
        self.encr_buf = self.nonce;
        self.aes.encrypt_block(&mut self.encr_buf);
    }

    /// C: `aes_ctr_update`. Processes `min(input.len(), output.len())` bytes
    /// and returns that count (the C's `*out_len`).
    pub fn update(&mut self, input: &[u8], output: &mut [u8]) -> usize {
        let max = input.len().min(output.len());
        let mut pos = self.encr_pos;
        let mut i = 0;
        while i < max {
            if pos == BLOCK_SIZE {
                self.increase_counter();
                self.encrypt_counter();
                while max - i >= BLOCK_SIZE {
                    for p in 0..BLOCK_SIZE {
                        output[i + p] = input[i + p] ^ self.encr_buf[p];
                    }
                    i += BLOCK_SIZE;
                    self.increase_counter();
                    self.encrypt_counter();
                }
                pos = 0;
                if i >= max {
                    break;
                }
            }
            output[i] = input[i] ^ self.encr_buf[pos];
            pos += 1;
            i += 1;
        }
        self.encr_pos = pos;
        i
    }

    /// In-place variant of [`AesCtrLe::update`] over the whole buffer.
    pub fn apply(&mut self, data: &mut [u8]) {
        let mut tmp = [0u8; 512];
        for chunk in data.chunks_mut(tmp.len()) {
            let n = chunk.len();
            tmp[..n].copy_from_slice(chunk);
            let done = self.update(&tmp[..n], chunk);
            debug_assert_eq!(done, n);
        }
    }

    /// C: `aes_ctr_release` (wipes key material and counter).
    pub fn release(&mut self) {
        self.nonce = [0; 16];
        self.encr_buf = [0; 16];
        self.encr_pos = BLOCK_SIZE;
        if let Ok(zero) = Aes::new(&[0u8; 16]) {
            self.aes = zero;
        }
    }
}

impl Drop for AesCtrLe {
    fn drop(&mut self) {
        self.release();
    }
}
