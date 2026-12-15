//! XXH64 (C: lib/common/xxhash.[ch], XXH64 one-shot and streaming).

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline]
fn round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2))
        .rotate_left(31)
        .wrapping_mul(P1)
}

#[inline]
fn merge_round(acc: u64, val: u64) -> u64 {
    (acc ^ round(0, val)).wrapping_mul(P1).wrapping_add(P4)
}

#[inline]
fn r64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[inline]
fn r32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn avalanche(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ (h >> 32)
}

fn finalize(mut h: u64, mut p: &[u8]) -> u64 {
    while p.len() >= 8 {
        h ^= round(0, r64(p));
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        p = &p[8..];
    }
    if p.len() >= 4 {
        h ^= u64::from(r32(p)).wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        p = &p[4..];
    }
    for &b in p {
        h ^= u64::from(b).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
    }
    avalanche(h)
}

/// One-shot XXH64.
pub fn xxh64(input: &[u8], seed: u64) -> u64 {
    let mut s = Xxh64::new(seed);
    s.update(input);
    s.digest()
}

/// Streaming XXH64 state (C: `XXH64_state_t`).
#[derive(Clone, Debug)]
pub struct Xxh64 {
    total_len: u64,
    v: [u64; 4],
    mem: [u8; 32],
    memsize: usize,
    seed: u64,
}

impl Xxh64 {
    pub fn new(seed: u64) -> Self {
        let mut s = Xxh64 {
            total_len: 0,
            v: [0; 4],
            mem: [0; 32],
            memsize: 0,
            seed,
        };
        s.reset(seed);
        s
    }

    pub fn reset(&mut self, seed: u64) {
        self.seed = seed;
        self.total_len = 0;
        self.memsize = 0;
        self.mem = [0; 32];
        self.v = [
            seed.wrapping_add(P1).wrapping_add(P2),
            seed.wrapping_add(P2),
            seed,
            seed.wrapping_sub(P1),
        ];
    }

    pub fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        if self.memsize + input.len() < 32 {
            self.mem[self.memsize..self.memsize + input.len()].copy_from_slice(input);
            self.memsize += input.len();
            return;
        }
        if self.memsize > 0 {
            let fill = 32 - self.memsize;
            self.mem[self.memsize..].copy_from_slice(&input[..fill]);
            let m = self.mem;
            self.stripe(&m);
            input = &input[fill..];
            self.memsize = 0;
        }
        while input.len() >= 32 {
            let (a, rest) = input.split_at(32);
            self.stripe(a);
            input = rest;
        }
        if !input.is_empty() {
            self.mem[..input.len()].copy_from_slice(input);
            self.memsize = input.len();
        }
    }

    fn stripe(&mut self, s: &[u8]) {
        self.v[0] = round(self.v[0], r64(&s[0..]));
        self.v[1] = round(self.v[1], r64(&s[8..]));
        self.v[2] = round(self.v[2], r64(&s[16..]));
        self.v[3] = round(self.v[3], r64(&s[24..]));
    }

    pub fn digest(&self) -> u64 {
        let mut h = if self.total_len >= 32 {
            let [v1, v2, v3, v4] = self.v;
            let mut h = v1
                .rotate_left(1)
                .wrapping_add(v2.rotate_left(7))
                .wrapping_add(v3.rotate_left(12))
                .wrapping_add(v4.rotate_left(18));
            h = merge_round(h, v1);
            h = merge_round(h, v2);
            h = merge_round(h, v3);
            merge_round(h, v4)
        } else {
            self.seed.wrapping_add(P5)
        };
        h = h.wrapping_add(self.total_len);
        finalize(h, &self.mem[..self.memsize])
    }
}
