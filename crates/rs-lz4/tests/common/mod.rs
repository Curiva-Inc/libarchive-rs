#![allow(dead_code)]
//! Shared corpus + RNG for the differential tests.

pub struct Rng(pub u64);
impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03)
    }
    pub fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
    pub fn fill(&mut self, buf: &mut [u8]) {
        for c in buf.chunks_mut(8) {
            let v = self.next().to_le_bytes();
            c.copy_from_slice(&v[..c.len()]);
        }
    }
}

const WORDS: &[&str] = &[
    "the",
    "quick",
    "brown",
    "fox",
    "jumps",
    "over",
    "lazy",
    "dog",
    "archive",
    "entry",
    "stream",
    "block",
    "frame",
    "compress",
    "decompress",
    "dictionary",
    "checksum",
    "literal",
    "match",
    "offset",
    "token",
    "window",
    "length",
    "history",
    "linked",
    "independent",
    "content",
    "header",
    "footer",
    "reader",
    "writer",
    "format",
    "tar",
    "cpio",
    "zip",
    "lz4",
    "legacy",
    "skippable",
    "magic",
    "number",
    "and",
    "or",
    "not",
    "is",
    "of",
    "in",
    "to",
    "a",
];

pub fn text(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let mut v = Vec::with_capacity(n + 16);
    while v.len() < n {
        let w = WORDS[r.below(WORDS.len() as u64) as usize];
        v.extend_from_slice(w.as_bytes());
        v.push(if r.below(12) == 0 { b'\n' } else { b' ' });
    }
    v.truncate(n);
    v
}

pub fn random(n: usize, seed: u64) -> Vec<u8> {
    let mut v = vec![0u8; n];
    Rng::new(seed).fill(&mut v);
    v
}

pub fn runs(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let mut v = Vec::with_capacity(n + 600);
    while v.len() < n {
        let b = r.next() as u8;
        let lim = if r.below(4) == 0 { 600 } else { 20 };
        let l = 1 + r.below(lim) as usize;
        v.extend(std::iter::repeat_n(b, l));
    }
    v.truncate(n);
    v
}

pub fn repeated(n: usize, period: usize, seed: u64) -> Vec<u8> {
    let pat = random(period.max(1), seed);
    (0..n).map(|i| pat[i % pat.len()]).collect()
}

/// text with random mutations and occasional long copies from far back
pub fn mixed(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let mut v: Vec<u8> = Vec::with_capacity(n + 70000);
    while v.len() < n {
        match r.below(6) {
            0 => {
                let l = 1 + r.below(3000) as usize;
                v.extend(text(l, r.next()));
            }
            1 => {
                let l = 1 + r.below(800) as usize;
                v.extend(random(l, r.next()));
            }
            2 => {
                let l = 1 + r.below(2000) as usize;
                v.extend(runs(l, r.next()));
            }
            3 => {
                let l = 1 + r.below(900) as usize;
                v.extend(repeated(l, 1 + r.below(40) as usize, r.next()));
            }
            _ => {
                if v.len() > 10 {
                    let l = (1 + r.below(70000) as usize).min(v.len());
                    let from = r.below((v.len() - l + 1) as u64) as usize;
                    let chunk: Vec<u8> = v[from..from + l].to_vec();
                    // mutate a few bytes
                    let mut chunk = chunk;
                    for _ in 0..r.below(6) {
                        let i = r.below(chunk.len() as u64) as usize;
                        chunk[i] = r.next() as u8;
                    }
                    v.extend(chunk);
                }
            }
        }
    }
    v.truncate(n);
    v
}

pub struct Sample {
    pub name: String,
    pub data: Vec<u8>,
}

fn s(name: &str, data: Vec<u8>) -> Sample {
    Sample {
        name: name.to_string(),
        data,
    }
}

/// The standard corpus (small and medium; the 8 MB entry is separate).
pub fn corpus() -> Vec<Sample> {
    let mut out = vec![s("empty", vec![]), s("one", vec![0x41])];
    for n in [
        2usize, 3, 4, 5, 8, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 24, 31, 32, 33, 63, 64, 255,
        256, 270, 271, 4095, 4096, 4097,
    ] {
        out.push(s(&format!("text{n}"), text(n, n as u64)));
        out.push(s(&format!("rand{n}"), random(n, n as u64 + 1000)));
        out.push(s(&format!("run{n}"), runs(n, n as u64 + 2000)));
        out.push(s(&format!("rep{n}"), repeated(n, 3, n as u64)));
    }
    for n in [
        65535usize,
        65536,
        65537,
        65546,
        65547,
        65548,
        65549,
        70000,
        131072,
        200000,
        1 << 20,
    ] {
        out.push(s(&format!("text{n}"), text(n, n as u64)));
        out.push(s(&format!("rand{n}"), random(n, n as u64 + 1000)));
        out.push(s(&format!("run{n}"), runs(n, n as u64 + 2000)));
        out.push(s(&format!("mixed{n}"), mixed(n, n as u64 + 3000)));
        out.push(s(&format!("rep{n}"), repeated(n, 1 + (n % 97), n as u64)));
    }
    out.push(s("allzero100k", vec![0u8; 100_000]));
    out.push(s("allzero1", vec![0u8; 1]));
    out.push(s("mixed1m", mixed(1 << 20, 77)));
    out
}

/// sizes around block boundaries of the 4 MB frame block / 64 KB window
pub fn boundary_samples() -> Vec<Sample> {
    let mut out = vec![];
    for n in [
        65536usize - 1,
        65536,
        65536 + 1,
        (4 << 20) - 1,
        4 << 20,
        (4 << 20) + 1,
        (4 << 20) + 13,
    ] {
        out.push(s(&format!("bmixed{n}"), mixed(n, n as u64 ^ 0xABCD)));
    }
    out
}

pub fn big_mixed() -> Vec<u8> {
    mixed(8 << 20, 0x5EED_8888)
}

// ---------------------------------------------------------------------------------------------
// LZ4F helpers
// ---------------------------------------------------------------------------------------------

pub fn conv_prefs(p: &rs_lz4::frame::Preferences) -> lz4_oracle::Preferences {
    lz4_oracle::Preferences {
        frame_info: lz4_oracle::FrameInfo {
            block_size_id: p.frame_info.block_size_id,
            block_mode: p.frame_info.block_mode,
            content_checksum_flag: p.frame_info.content_checksum_flag,
            frame_type: p.frame_info.frame_type,
            content_size: p.frame_info.content_size,
            dict_id: p.frame_info.dict_id,
            block_checksum_flag: p.frame_info.block_checksum_flag,
        },
        compression_level: p.compression_level,
        auto_flush: p.auto_flush,
        favor_dec_speed: p.favor_dec_speed,
        reserved: [0; 3],
    }
}

pub fn conv_finfo(i: &lz4_oracle::FrameInfo) -> rs_lz4::frame::FrameInfo {
    rs_lz4::frame::FrameInfo {
        block_size_id: i.block_size_id,
        block_mode: i.block_mode,
        content_checksum_flag: i.content_checksum_flag,
        frame_type: i.frame_type,
        content_size: i.content_size,
        dict_id: i.dict_id,
        block_checksum_flag: i.block_checksum_flag,
    }
}

pub const LEVELS: &[i32] = &[-30, -5, -2, -1, 0, 1, 2, 3, 4, 6, 9, 10, 11, 12, 13, 20];

/// A valid random `Preferences` (content size 0 or `len`).
pub fn random_prefs(r: &mut Rng, len: usize) -> rs_lz4::frame::Preferences {
    let mut p = rs_lz4::frame::Preferences::init();
    p.frame_info.block_size_id = [0u32, 4, 5, 6, 7][r.below(5) as usize];
    p.frame_info.block_mode = r.below(2) as u32;
    p.frame_info.content_checksum_flag = r.below(2) as u32;
    p.frame_info.block_checksum_flag = r.below(2) as u32;
    p.frame_info.content_size = if r.below(2) == 0 { 0 } else { len as u64 };
    p.frame_info.dict_id = if r.below(4) == 0 { r.next() as u32 } else { 0 };
    p.compression_level = LEVELS[r.below(LEVELS.len() as u64) as usize];
    p.auto_flush = r.below(2) as u32;
    p.favor_dec_speed = r.below(2) as u32;
    p
}
