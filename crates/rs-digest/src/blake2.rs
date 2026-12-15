//! BLAKE2s and BLAKE2sp. C: libarchive/archive_blake2s_ref.c and
//! archive_blake2sp_ref.c (the reference implementation, in-tree).
//! BLAKE2b/bp/xs/xb are not used by libarchive and not ported.

pub const BLAKE2S_BLOCKBYTES: usize = 64;
pub const BLAKE2S_OUTBYTES: usize = 32;
pub const BLAKE2S_KEYBYTES: usize = 32;
pub const BLAKE2S_SALTBYTES: usize = 8;
pub const BLAKE2S_PERSONALBYTES: usize = 8;

const PARALLELISM_DEGREE: usize = 8;

/// The C functions return -1 on bad parameters or misuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blake2Error;

impl std::fmt::Display for Blake2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid BLAKE2 parameters or state")
    }
}

impl std::error::Error for Blake2Error {}

const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const SIGMA: [[u8; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// The 32 byte parameter block (`blake2s_param`, packed, little endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Blake2sParam {
    pub digest_length: u8,
    pub key_length: u8,
    pub fanout: u8,
    pub depth: u8,
    pub leaf_length: u32,
    pub node_offset: u32,
    pub xof_length: u16,
    pub node_depth: u8,
    pub inner_length: u8,
    pub salt: [u8; BLAKE2S_SALTBYTES],
    pub personal: [u8; BLAKE2S_PERSONALBYTES],
}

impl Blake2sParam {
    fn to_bytes(self) -> [u8; 32] {
        let mut p = [0u8; 32];
        p[0] = self.digest_length;
        p[1] = self.key_length;
        p[2] = self.fanout;
        p[3] = self.depth;
        p[4..8].copy_from_slice(&self.leaf_length.to_le_bytes());
        p[8..12].copy_from_slice(&self.node_offset.to_le_bytes());
        p[12..14].copy_from_slice(&self.xof_length.to_le_bytes());
        p[14] = self.node_depth;
        p[15] = self.inner_length;
        p[16..24].copy_from_slice(&self.salt);
        p[24..32].copy_from_slice(&self.personal);
        p
    }

    fn sequential(outlen: usize, keylen: usize) -> Self {
        Blake2sParam {
            digest_length: outlen as u8,
            key_length: keylen as u8,
            fanout: 1,
            depth: 1,
            ..Default::default()
        }
    }
}

/// `blake2s_state`.
#[derive(Clone)]
pub struct Blake2s {
    h: [u32; 8],
    t: [u32; 2],
    f: [u32; 2],
    buf: [u8; BLAKE2S_BLOCKBYTES],
    buflen: usize,
    outlen: usize,
    last_node: bool,
}

#[inline(always)]
fn g(v: &mut [u32; 16], mx: u32, my: u32, [a, b, c, d]: [usize; 4]) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(mx);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(my);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

impl Blake2s {
    // C: blake2s_init0 (zeroed state, h = IV)
    fn init0() -> Self {
        Blake2s {
            h: IV,
            t: [0; 2],
            f: [0; 2],
            buf: [0; BLAKE2S_BLOCKBYTES],
            buflen: 0,
            outlen: 0,
            last_node: false,
        }
    }

    /// C: `blake2s_init_param`.
    pub fn init_param(p: &Blake2sParam) -> Self {
        let mut s = Self::init0();
        let bytes = p.to_bytes();
        for (h, c) in s.h.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *h ^= u32::from_le_bytes(*c);
        }
        s.outlen = usize::from(p.digest_length);
        s
    }

    /// C: `blake2s_init`.
    pub fn new(outlen: usize) -> Result<Self, Blake2Error> {
        if outlen == 0 || outlen > BLAKE2S_OUTBYTES {
            return Err(Blake2Error);
        }
        Ok(Self::init_param(&Blake2sParam::sequential(outlen, 0)))
    }

    /// C: `blake2s_init_key`.
    pub fn new_keyed(outlen: usize, key: &[u8]) -> Result<Self, Blake2Error> {
        if outlen == 0 || outlen > BLAKE2S_OUTBYTES {
            return Err(Blake2Error);
        }
        if key.is_empty() || key.len() > BLAKE2S_KEYBYTES {
            return Err(Blake2Error);
        }
        let mut s = Self::init_param(&Blake2sParam::sequential(outlen, key.len()));
        let mut block = [0u8; BLAKE2S_BLOCKBYTES];
        block[..key.len()].copy_from_slice(key);
        s.update(&block);
        Ok(s)
    }

    fn increment_counter(&mut self, inc: u32) {
        self.t[0] = self.t[0].wrapping_add(inc);
        self.t[1] = self.t[1].wrapping_add(u32::from(self.t[0] < inc));
    }

    fn set_lastblock(&mut self) {
        if self.last_node {
            self.f[1] = u32::MAX;
        }
        self.f[0] = u32::MAX;
    }

    fn compress(&mut self, block: &[u8; BLAKE2S_BLOCKBYTES]) {
        let mut m = [0u32; 16];
        for (w, c) in m.iter_mut().zip(block.as_chunks::<4>().0) {
            *w = u32::from_le_bytes(*c);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..12].copy_from_slice(&IV[..4]);
        v[12] = self.t[0] ^ IV[4];
        v[13] = self.t[1] ^ IV[5];
        v[14] = self.f[0] ^ IV[6];
        v[15] = self.f[1] ^ IV[7];
        const COLS: [[usize; 4]; 8] = [
            [0, 4, 8, 12],
            [1, 5, 9, 13],
            [2, 6, 10, 14],
            [3, 7, 11, 15],
            [0, 5, 10, 15],
            [1, 6, 11, 12],
            [2, 7, 8, 13],
            [3, 4, 9, 14],
        ];
        for sigma in &SIGMA {
            for (i, idx) in COLS.iter().enumerate() {
                let mx = m[usize::from(sigma[2 * i])];
                let my = m[usize::from(sigma[2 * i + 1])];
                g(&mut v, mx, my, *idx);
            }
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    /// C: `blake2s_update`. Note the last (possibly full) block is always
    /// held back in the buffer until `finalize`.
    pub fn update(&mut self, mut input: &[u8]) {
        if input.is_empty() {
            return;
        }
        let left = self.buflen;
        let fill = BLAKE2S_BLOCKBYTES - left;
        if input.len() > fill {
            self.buflen = 0;
            self.buf[left..].copy_from_slice(&input[..fill]);
            self.increment_counter(BLAKE2S_BLOCKBYTES as u32);
            let blk = self.buf;
            self.compress(&blk);
            input = &input[fill..];
            while input.len() > BLAKE2S_BLOCKBYTES {
                self.increment_counter(BLAKE2S_BLOCKBYTES as u32);
                let (blk, rest) = input.split_at(BLAKE2S_BLOCKBYTES);
                let mut b = [0u8; BLAKE2S_BLOCKBYTES];
                b.copy_from_slice(blk);
                self.compress(&b);
                input = rest;
            }
        }
        let bl = self.buflen;
        self.buf[bl..bl + input.len()].copy_from_slice(input);
        self.buflen += input.len();
    }

    /// C: `blake2s_final`. Writes `out.len()` bytes (at most 32; the C
    /// copies `outlen` bytes of the 32 byte hash and requires
    /// `outlen >= state.outlen`). A second call fails.
    pub fn finalize(&mut self, out: &mut [u8]) -> Result<(), Blake2Error> {
        if out.len() < self.outlen || self.f[0] != 0 {
            return Err(Blake2Error);
        }
        self.increment_counter(self.buflen as u32);
        self.set_lastblock();
        let bl = self.buflen;
        self.buf[bl..].fill(0);
        let blk = self.buf;
        self.compress(&blk);
        let mut buffer = [0u8; BLAKE2S_OUTBYTES];
        for (o, w) in buffer.as_chunks_mut::<4>().0.iter_mut().zip(self.h) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        // The C copies `outlen` bytes out of a 32 byte buffer; for
        // `outlen > 32` it would overread, so cap at the buffer size.
        let n = out.len().min(BLAKE2S_OUTBYTES);
        out[..n].copy_from_slice(&buffer[..n]);
        Ok(())
    }

    /// Digest length the state was initialised for.
    pub fn outlen(&self) -> usize {
        self.outlen
    }
}

/// C: `blake2s` (simple API).
pub fn blake2s(out: &mut [u8], input: &[u8], key: &[u8]) -> Result<(), Blake2Error> {
    let outlen = out.len();
    if outlen == 0 || outlen > BLAKE2S_OUTBYTES || key.len() > BLAKE2S_KEYBYTES {
        return Err(Blake2Error);
    }
    let mut s = if key.is_empty() {
        Blake2s::new(outlen)?
    } else {
        Blake2s::new_keyed(outlen, key)?
    };
    s.update(input);
    s.finalize(out)?;
    Ok(())
}

/// `blake2sp_state`: eight leaves and a root.
#[derive(Clone)]
pub struct Blake2sp {
    s: [Blake2s; PARALLELISM_DEGREE],
    r: Blake2s,
    buf: [u8; PARALLELISM_DEGREE * BLAKE2S_BLOCKBYTES],
    buflen: usize,
    outlen: usize,
}

fn init_leaf(outlen: usize, keylen: usize, offset: u32) -> Blake2s {
    let p = Blake2sParam {
        digest_length: outlen as u8,
        key_length: keylen as u8,
        fanout: PARALLELISM_DEGREE as u8,
        depth: 2,
        leaf_length: 0,
        node_offset: offset,
        xof_length: 0,
        node_depth: 0,
        inner_length: BLAKE2S_OUTBYTES as u8,
        salt: [0; 8],
        personal: [0; 8],
    };
    let mut s = Blake2s::init_param(&p);
    // blake2sp_init_leaf_param: the output length is given by inner_length
    s.outlen = usize::from(p.inner_length);
    s
}

fn init_root(outlen: usize, keylen: usize) -> Blake2s {
    let p = Blake2sParam {
        digest_length: outlen as u8,
        key_length: keylen as u8,
        fanout: PARALLELISM_DEGREE as u8,
        depth: 2,
        leaf_length: 0,
        node_offset: 0,
        xof_length: 0,
        node_depth: 1,
        inner_length: BLAKE2S_OUTBYTES as u8,
        salt: [0; 8],
        personal: [0; 8],
    };
    Blake2s::init_param(&p)
}

impl Blake2sp {
    fn init_inner(outlen: usize, keylen: usize) -> Self {
        let mut s = Blake2sp {
            s: std::array::from_fn(|i| init_leaf(outlen, keylen, i as u32)),
            r: init_root(outlen, keylen),
            buf: [0; PARALLELISM_DEGREE * BLAKE2S_BLOCKBYTES],
            buflen: 0,
            outlen,
        };
        s.r.last_node = true;
        s.s[PARALLELISM_DEGREE - 1].last_node = true;
        s
    }

    /// C: `blake2sp_init`.
    pub fn new(outlen: usize) -> Result<Self, Blake2Error> {
        if outlen == 0 || outlen > BLAKE2S_OUTBYTES {
            return Err(Blake2Error);
        }
        Ok(Self::init_inner(outlen, 0))
    }

    /// C: `blake2sp_init_key`.
    pub fn new_keyed(outlen: usize, key: &[u8]) -> Result<Self, Blake2Error> {
        if outlen == 0 || outlen > BLAKE2S_OUTBYTES {
            return Err(Blake2Error);
        }
        if key.is_empty() || key.len() > BLAKE2S_KEYBYTES {
            return Err(Blake2Error);
        }
        let mut s = Self::init_inner(outlen, key.len());
        let mut block = [0u8; BLAKE2S_BLOCKBYTES];
        block[..key.len()].copy_from_slice(key);
        for leaf in s.s.iter_mut() {
            leaf.update(&block);
        }
        Ok(s)
    }

    /// C: `blake2sp_update`.
    pub fn update(&mut self, mut input: &[u8]) {
        const SUPER: usize = PARALLELISM_DEGREE * BLAKE2S_BLOCKBYTES;
        let mut left = self.buflen;
        let fill = SUPER - left;
        if left > 0 && input.len() >= fill {
            self.buf[left..].copy_from_slice(&input[..fill]);
            for i in 0..PARALLELISM_DEGREE {
                let start = i * BLAKE2S_BLOCKBYTES;
                self.s[i].update(&self.buf[start..start + BLAKE2S_BLOCKBYTES]);
            }
            input = &input[fill..];
            left = 0;
        }
        let rounds = input.len() / SUPER;
        for (i, leaf) in self.s.iter_mut().enumerate() {
            for k in 0..rounds {
                let start = k * SUPER + i * BLAKE2S_BLOCKBYTES;
                leaf.update(&input[start..start + BLAKE2S_BLOCKBYTES]);
            }
        }
        let tail = &input[rounds * SUPER..];
        self.buf[left..left + tail.len()].copy_from_slice(tail);
        self.buflen = left + tail.len();
    }

    /// C: `blake2sp_final`.
    pub fn finalize(&mut self, out: &mut [u8]) -> Result<(), Blake2Error> {
        if out.len() < self.outlen {
            return Err(Blake2Error);
        }
        let mut hash = [[0u8; BLAKE2S_OUTBYTES]; PARALLELISM_DEGREE];
        for i in 0..PARALLELISM_DEGREE {
            if self.buflen > i * BLAKE2S_BLOCKBYTES {
                let left = (self.buflen - i * BLAKE2S_BLOCKBYTES).min(BLAKE2S_BLOCKBYTES);
                let start = i * BLAKE2S_BLOCKBYTES;
                self.s[i].update(&self.buf[start..start + left]);
            }
            // C ignores the return value of the leaf finals.
            let _ = self.s[i].finalize(&mut hash[i]);
        }
        for h in &hash {
            self.r.update(h);
        }
        let n = self.outlen;
        self.r.finalize(&mut out[..n])
    }
}

/// C: `blake2sp` (simple API; a separate code path from the streaming one).
pub fn blake2sp(out: &mut [u8], input: &[u8], key: &[u8]) -> Result<(), Blake2Error> {
    const SUPER: usize = PARALLELISM_DEGREE * BLAKE2S_BLOCKBYTES;
    let outlen = out.len();
    if outlen == 0 || outlen > BLAKE2S_OUTBYTES || key.len() > BLAKE2S_KEYBYTES {
        return Err(Blake2Error);
    }
    let keylen = key.len();
    let mut leaves: [Blake2s; PARALLELISM_DEGREE] =
        std::array::from_fn(|i| init_leaf(outlen, keylen, i as u32));
    leaves[PARALLELISM_DEGREE - 1].last_node = true;
    if keylen > 0 {
        let mut block = [0u8; BLAKE2S_BLOCKBYTES];
        block[..keylen].copy_from_slice(key);
        for leaf in leaves.iter_mut() {
            leaf.update(&block);
        }
    }
    let mut hash = [[0u8; BLAKE2S_OUTBYTES]; PARALLELISM_DEGREE];
    for (i, leaf) in leaves.iter_mut().enumerate() {
        let mut off = i * BLAKE2S_BLOCKBYTES;
        let mut inlen = input.len();
        while inlen >= SUPER {
            leaf.update(&input[off..off + BLAKE2S_BLOCKBYTES]);
            off += SUPER;
            inlen -= SUPER;
        }
        if inlen > i * BLAKE2S_BLOCKBYTES {
            let left = inlen - i * BLAKE2S_BLOCKBYTES;
            let len = left.min(BLAKE2S_BLOCKBYTES);
            leaf.update(&input[off..off + len]);
        }
        let _ = leaf.finalize(&mut hash[i]);
    }
    let mut root = init_root(outlen, keylen);
    root.last_node = true;
    for h in &hash {
        root.update(h);
    }
    root.finalize(out)
}
