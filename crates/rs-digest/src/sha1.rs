//! SHA-1 (FIPS 180-4). C: libarchive/archive_digest.c (`archive_sha1_*`).

use crate::buffer::Buffer;
use crate::Digest;

#[derive(Clone)]
pub struct Sha1 {
    state: [u32; 5],
    buf: Buffer<64>,
    len: u64,
}

fn compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for (x, c) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *x = u32::from_be_bytes(*c);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    macro_rules! rounds {
        ($range:expr, $f:expr, $k:expr) => {
            for i in $range {
                let f: u32 = $f(b, c, d);
                let t = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add($k)
                    .wrapping_add(w[i]);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = t;
            }
        };
    }
    rounds!(
        0..20,
        |b: u32, c: u32, d: u32| (b & c) | (!b & d),
        0x5a827999u32
    );
    rounds!(20..40, |b: u32, c: u32, d: u32| b ^ c ^ d, 0x6ed9eba1u32);
    rounds!(
        40..60,
        |b: u32, c: u32, d: u32| (b & c) | (b & d) | (c & d),
        0x8f1bbcdcu32
    );
    rounds!(60..80, |b: u32, c: u32, d: u32| b ^ c ^ d, 0xca62c1d6u32);
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Digest for Sha1 {
    const BLOCK_LEN: usize = 64;
    const OUTPUT_LEN: usize = 20;
    type Output = [u8; 20];

    fn new() -> Self {
        Sha1 {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0],
            buf: Buffer::new(),
            len: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        let st = &mut self.state;
        self.buf.update(data, |b| compress(st, b));
    }

    fn finalize(&mut self) -> [u8; 20] {
        let bits = u128::from(self.len.wrapping_mul(8));
        let st = &mut self.state;
        self.buf.pad(bits, 8, true, |b| compress(st, b));
        let mut out = [0u8; 20];
        for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            o.copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}
