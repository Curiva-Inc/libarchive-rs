//! Deterministic test corpus for the encoder differential tests (included via `#[path]`).
#![allow(dead_code, clippy::should_implement_trait)]

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

pub fn random_bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    (0..n).map(|_| (r.next() >> 24) as u8).collect()
}

const WORDS: [&str; 40] = [
    "the",
    "of",
    "and",
    "compression",
    "archive",
    "library",
    "stream",
    "block",
    "match",
    "literal",
    "distance",
    "length",
    "range",
    "coder",
    "probability",
    "state",
    "dictionary",
    "window",
    "buffer",
    "output",
    "input",
    "encoder",
    "decoder",
    "check",
    "index",
    "header",
    "footer",
    "filter",
    "delta",
    "branch",
    "call",
    "jump",
    "kernel",
    "test",
    "data",
    "byte",
    "word",
    "line",
    "text",
    "end",
];

pub fn text(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    let mut v = Vec::with_capacity(n + 16);
    while v.len() < n {
        let w = WORDS[r.below(WORDS.len() as u64) as usize];
        v.extend_from_slice(w.as_bytes());
        v.push(if r.below(12) == 0 { b'\n' } else { b' ' });
    }
    v.truncate(n);
    v
}

pub fn runs(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    let mut v = Vec::with_capacity(n + 600);
    while v.len() < n {
        let b = (r.next() >> 30) as u8;
        let l = 1 + r.below(600) as usize;
        v.extend(std::iter::repeat_n(b, l));
    }
    v.truncate(n);
    v
}

pub fn pattern(n: usize, period: usize, seed: u64) -> Vec<u8> {
    let p = random_bytes(period, seed);
    (0..n).map(|i| p[i % period]).collect()
}

/// Data that looks like machine code for the BCJ filters: opcode bytes with call/jump
/// instructions of several architectures plus relative offsets.
pub fn exe_like(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    let mut v = Vec::with_capacity(n + 16);
    while v.len() < n {
        match r.below(14) {
            0 | 1 => {
                // x86 call/jmp rel32
                v.push(if r.below(2) == 0 { 0xE8 } else { 0xE9 });
                let off = r.below(0x4000) as u32;
                let off = if r.below(4) == 0 {
                    off.wrapping_neg()
                } else {
                    off
                };
                v.extend_from_slice(&off.to_le_bytes());
            }
            2 => {
                // ARM BL
                let off = r.below(0x100000) as u32;
                v.extend_from_slice(&(0xEB00_0000u32 | off).to_le_bytes());
            }
            3 => {
                // ARM64 BL / ADRP
                let off = r.below(0x100000) as u32;
                v.extend_from_slice(&(0x9400_0000u32 | off).to_le_bytes());
            }
            4 => {
                let off = r.below(0x40000) as u32;
                v.extend_from_slice(
                    &(0x9000_0000u32 | ((off & 3) << 29) | ((off >> 2) << 5) | 3).to_le_bytes(),
                );
            }
            5 => {
                // PowerPC bl
                let off = r.below(0x100000) as u32;
                v.extend_from_slice(&(0x4800_0001u32 | (off << 2)).to_be_bytes());
            }
            6 => {
                // SPARC call
                let off = r.below(0x100000) as u32;
                v.extend_from_slice(&(0x4000_0000u32 | off).to_be_bytes());
            }
            7 => {
                // ARM Thumb BL pair
                let off = r.below(0x200000) as u32;
                let hi = 0xF000 | ((off >> 12) & 0x7FF);
                let lo = 0xF800 | ((off >> 1) & 0x7FF);
                v.extend_from_slice(&(hi as u16).to_le_bytes());
                v.extend_from_slice(&(lo as u16).to_le_bytes());
            }
            8 => {
                // IA-64 style bundle: template byte + 16 bytes
                let mut b = [0u8; 16];
                for x in &mut b {
                    *x = r.next() as u8;
                }
                b[0] = (b[0] & 0xE0) | [0x10u8, 0x12, 0x16, 0x17, 0x18][r.below(5) as usize];
                v.extend_from_slice(&b);
            }
            9 | 10 => {
                for _ in 0..4 {
                    v.push(r.below(8) as u8);
                }
            }
            _ => {
                let k = 1 + r.below(6) as usize;
                for _ in 0..k {
                    v.push(r.next() as u8);
                }
            }
        }
    }
    v.truncate(n);
    v
}

pub fn mixed(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed | 1);
    let mut v = Vec::with_capacity(n + (1 << 16));
    while v.len() < n {
        let len = 1 + r.below(1 << 16) as usize;
        let s = r.next();
        match r.below(7) {
            0 => v.extend(text(len, s)),
            1 => v.extend(random_bytes(len.min(8192), s)),
            2 => v.extend(runs(len, s)),
            3 => v.extend(pattern(len, 1 + r.below(300) as usize, s)),
            4 => v.extend(exe_like(len, s)),
            5 => {
                // copy of an earlier part of the output (long-distance match)
                if v.len() > 100 {
                    let start = r.below(v.len() as u64 - 50) as usize;
                    let l = (len).min(v.len() - start);
                    let chunk = v[start..start + l].to_vec();
                    v.extend(chunk);
                }
            }
            _ => v.extend(text(len, s)),
        }
    }
    v.truncate(n);
    v
}

/// The standard set of inputs, `big` adds the 10 MB mixed buffer.
pub fn corpus(big: bool) -> Vec<(String, Vec<u8>)> {
    let mut c: Vec<(String, Vec<u8>)> = vec![
        ("empty".into(), vec![]),
        ("1byte".into(), vec![0x41]),
        ("2bytes".into(), vec![0x41, 0x41]),
        ("3same".into(), vec![7, 7, 7]),
        ("tiny-text".into(), b"hello hello hello world".to_vec()),
        ("text-100k".into(), text(100_000, 11)),
        ("random-70k".into(), random_bytes(70_000, 12)),
        ("zeros-1m".into(), vec![0u8; 1 << 20]),
        ("runs-300k".into(), runs(300_000, 13)),
        ("pattern-5-200k".into(), pattern(200_000, 5, 14)),
        ("pattern-1000-300k".into(), pattern(300_000, 1000, 15)),
        ("exe-400k".into(), exe_like(400_000, 16)),
        ("mixed-1m".into(), mixed(1 << 20, 17)),
    ];
    for n in [
        4095usize,
        4096,
        4097,
        65535,
        65536,
        65537,
        65536 * 2 + 3,
        (1 << 21) - 1,
        1 << 21,
        (1 << 21) + 1,
    ] {
        c.push((format!("text-{n}"), text(n, 20 + n as u64)));
        if n >= 65535 {
            c.push((format!("mixed-{n}"), mixed(n, 40 + n as u64)));
        }
    }
    if big {
        c.push(("mixed-10m".into(), mixed(10 * 1024 * 1024, 99)));
    }
    c
}
