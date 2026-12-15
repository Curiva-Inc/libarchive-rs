//! xxHash32 (as bundled with lz4 1.9.4: `lib/xxhash.c`, `XXH32_*`).

const PRIME32_1: u32 = 2_654_435_761;
const PRIME32_2: u32 = 2_246_822_519;
const PRIME32_3: u32 = 3_266_489_917;
const PRIME32_4: u32 = 668_265_263;
const PRIME32_5: u32 = 374_761_393;

#[inline]
fn round(acc: u32, input: u32) -> u32 {
    acc.wrapping_add(input.wrapping_mul(PRIME32_2))
        .rotate_left(13)
        .wrapping_mul(PRIME32_1)
}

#[inline]
fn rd32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn finalize(mut h32: u32, mut p: &[u8]) -> u32 {
    while p.len() >= 4 {
        h32 = h32
            .wrapping_add(rd32(p).wrapping_mul(PRIME32_3))
            .rotate_left(17)
            .wrapping_mul(PRIME32_4);
        p = &p[4..];
    }
    for &b in p {
        h32 = h32
            .wrapping_add((b as u32).wrapping_mul(PRIME32_5))
            .rotate_left(11)
            .wrapping_mul(PRIME32_1);
    }
    h32 ^= h32 >> 15;
    h32 = h32.wrapping_mul(PRIME32_2);
    h32 ^= h32 >> 13;
    h32 = h32.wrapping_mul(PRIME32_3);
    h32 ^= h32 >> 16;
    h32
}

/// One-shot XXH32.
// C: lib/xxhash.c XXH32()
pub fn xxh32(input: &[u8], seed: u32) -> u32 {
    let len = input.len();
    let mut p = input;
    let mut h32;
    if len >= 16 {
        let mut v1 = seed.wrapping_add(PRIME32_1).wrapping_add(PRIME32_2);
        let mut v2 = seed.wrapping_add(PRIME32_2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(PRIME32_1);
        while p.len() >= 16 {
            v1 = round(v1, rd32(&p[0..]));
            v2 = round(v2, rd32(&p[4..]));
            v3 = round(v3, rd32(&p[8..]));
            v4 = round(v4, rd32(&p[12..]));
            p = &p[16..];
        }
        h32 = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
    } else {
        h32 = seed.wrapping_add(PRIME32_5);
    }
    h32 = h32.wrapping_add(len as u32);
    finalize(h32, p)
}

/// Streaming XXH32 state.
#[derive(Clone, Debug)]
pub struct Xxh32State {
    total_len_32: u32,
    large_len: u32,
    v1: u32,
    v2: u32,
    v3: u32,
    v4: u32,
    mem32: [u8; 16],
    memsize: u32,
}

impl Default for Xxh32State {
    fn default() -> Self {
        Self::new(0)
    }
}

impl Xxh32State {
    // C: XXH32_reset
    pub fn new(seed: u32) -> Self {
        Xxh32State {
            total_len_32: 0,
            large_len: 0,
            v1: seed.wrapping_add(PRIME32_1).wrapping_add(PRIME32_2),
            v2: seed.wrapping_add(PRIME32_2),
            v3: seed,
            v4: seed.wrapping_sub(PRIME32_1),
            mem32: [0; 16],
            memsize: 0,
        }
    }

    pub fn reset(&mut self, seed: u32) {
        *self = Self::new(seed);
    }

    // C: XXH32_update
    pub fn update(&mut self, input: &[u8]) {
        let len = input.len();
        let mut p = input;
        self.total_len_32 = self.total_len_32.wrapping_add(len as u32);
        self.large_len |= ((len >= 16) as u32) | ((self.total_len_32 >= 16) as u32);

        if (self.memsize as usize) + len < 16 {
            let m = self.memsize as usize;
            self.mem32[m..m + len].copy_from_slice(p);
            self.memsize += len as u32;
            return;
        }
        if self.memsize > 0 {
            let m = self.memsize as usize;
            let fill = 16 - m;
            self.mem32[m..16].copy_from_slice(&p[..fill]);
            let b = self.mem32;
            self.v1 = round(self.v1, rd32(&b[0..]));
            self.v2 = round(self.v2, rd32(&b[4..]));
            self.v3 = round(self.v3, rd32(&b[8..]));
            self.v4 = round(self.v4, rd32(&b[12..]));
            p = &p[fill..];
            self.memsize = 0;
        }
        while p.len() >= 16 {
            self.v1 = round(self.v1, rd32(&p[0..]));
            self.v2 = round(self.v2, rd32(&p[4..]));
            self.v3 = round(self.v3, rd32(&p[8..]));
            self.v4 = round(self.v4, rd32(&p[12..]));
            p = &p[16..];
        }
        if !p.is_empty() {
            self.mem32[..p.len()].copy_from_slice(p);
            self.memsize = p.len() as u32;
        }
    }

    // C: XXH32_digest
    pub fn digest(&self) -> u32 {
        let mut h32 = if self.large_len != 0 {
            self.v1
                .rotate_left(1)
                .wrapping_add(self.v2.rotate_left(7))
                .wrapping_add(self.v3.rotate_left(12))
                .wrapping_add(self.v4.rotate_left(18))
        } else {
            self.v3.wrapping_add(PRIME32_5)
        };
        h32 = h32.wrapping_add(self.total_len_32);
        finalize(h32, &self.mem32[..self.memsize as usize])
    }
}
