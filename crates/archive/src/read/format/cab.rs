//! Microsoft Cabinet (CAB) reader: none / MSZIP / LZX (Quantum is reported as unsupported, as in C).
//!
//! C: libarchive/archive_read_support_format_cab.c

use std::borrow::Cow;

use rs_zlib::{Inflater, Z_OK, Z_STREAM_END};

use crate::endian::{archive_le16dec, archive_le16enc, archive_le32dec, archive_le32enc};
use crate::entry::{Entry, AE_IFREG};
use crate::error::*;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::string::sconv::StringConv;
use crate::time::{mktime, Tm};
use crate::util::*;

// ---------------------------------------------------------------------------------------------
// LZX decoder state
// ---------------------------------------------------------------------------------------------

const VERBATIM_BLOCK: i8 = 1;
const ALIGNED_OFFSET_BLOCK: i8 = 2;
const UNCOMPRESSED_BLOCK: i8 = 3;

const SLOTS: [i32; 11] = [30, 32, 34, 36, 38, 42, 50, 66, 98, 162, 290];
const SLOT_BASE: i32 = 15;
const SLOT_MAX: i32 = 21;

const ST_RD_TRANSLATION: i32 = 0;
const ST_RD_TRANSLATION_SIZE: i32 = 1;
const ST_RD_BLOCK_TYPE: i32 = 2;
const ST_RD_BLOCK_SIZE: i32 = 3;
const ST_RD_ALIGNMENT: i32 = 4;
const ST_RD_R0: i32 = 5;
const ST_RD_R1: i32 = 6;
const ST_RD_R2: i32 = 7;
const ST_COPY_UNCOMP1: i32 = 8;
const ST_COPY_UNCOMP2: i32 = 9;
const ST_RD_ALIGNED_OFFSET: i32 = 10;
const ST_RD_VERBATIM: i32 = 11;
const ST_RD_PRE_MAIN_TREE_256: i32 = 12;
const ST_MAIN_TREE_256: i32 = 13;
const ST_RD_PRE_MAIN_TREE_REM: i32 = 14;
const ST_MAIN_TREE_REM: i32 = 15;
const ST_RD_PRE_LENGTH_TREE: i32 = 16;
const ST_LENGTH_TREE: i32 = 17;
const ST_MAIN: i32 = 18;
const ST_LENGTH: i32 = 19;
const ST_OFFSET: i32 = 20;
const ST_REAL_POS: i32 = 21;
const ST_COPY: i32 = 22;

#[derive(Clone, Copy, Default)]
struct LzxPos {
    base: i32,
    footer_bits: i32,
}

#[derive(Clone, Copy, Default)]
struct LzxBr {
    cache_buffer: u64,
    cache_avail: i32,
    odd: u8,
    have_odd: bool,
}

#[derive(Default)]
struct Huffman {
    len_size: i32,
    freq: [i32; 17],
    bitlen: Vec<u8>,
    max_bits: i32,
    tbl_bits: i32,
    #[allow(dead_code)]
    tree_used: i32,
    tbl: Vec<u16>,
}

/// Per-call stream buffers (`next_in`/`avail_in`/`next_out`/`avail_out`).
struct Io<'a> {
    inp: &'a [u8],
    in_pos: usize,
    out: &'a mut [u8],
    out_pos: usize,
}

impl Io<'_> {
    fn avail_in(&self) -> usize {
        self.inp.len() - self.in_pos
    }
    fn avail_out(&self) -> usize {
        self.out.len() - self.out_pos
    }
}

#[derive(Default)]
struct Lzx {
    state: i32,
    w_size: i32,
    w_mask: i32,
    w_buff: Vec<u8>,
    w_pos: i32,
    copy_pos: i32,
    copy_len: i32,
    translation_size: u32,
    translation: u8,
    block_type: i8,
    block_size: usize,
    block_bytes_avail: usize,
    r0: i32,
    r1: i32,
    r2: i32,
    rbytes: [u8; 4],
    rbytes_avail: i32,
    length_header: i32,
    position_slot: i32,
    offset_bits: i32,
    pos_tbl: Vec<LzxPos>,
    br: LzxBr,
    at: Huffman,
    lt: Huffman,
    mt: Huffman,
    pt: Huffman,
    loop_: i32,
    error: i32,
    // The stream totals of `struct lzx_stream` that the caller reads.
    total_in: i64,
    total_out: i64,
}

fn cache_mask(n: i32) -> u32 {
    if n >= 32 {
        0xFFFF_FFFF
    } else if n <= 0 {
        0
    } else {
        (1u32 << n) - 1
    }
}

fn br_bits(br: &LzxBr, n: i32) -> u32 {
    let sh = br.cache_avail - n;
    let v = if (0..64).contains(&sh) {
        br.cache_buffer >> sh
    } else {
        0
    };
    (v as u32) & cache_mask(n)
}

fn br_bits_forced(br: &LzxBr, n: i32) -> u32 {
    let sh = n - br.cache_avail;
    let v = if (0..64).contains(&sh) {
        br.cache_buffer << sh
    } else {
        0
    };
    (v as u32) & cache_mask(n)
}

fn br_has(br: &LzxBr, n: i32) -> bool {
    br.cache_avail >= n
}

fn br_consume(br: &mut LzxBr, n: i32) {
    br.cache_avail -= n;
}

/// C: lzx_br_fillup
fn br_fillup(inp: &[u8], pos: &mut usize, br: &mut LzxBr) -> bool {
    let mut n = 64 - br.cache_avail;
    loop {
        let avail = inp.len() - *pos;
        match n >> 4 {
            4 => {
                if avail >= 8 {
                    let p = &inp[*pos..];
                    br.cache_buffer = (p[1] as u64) << 56
                        | (p[0] as u64) << 48
                        | (p[3] as u64) << 40
                        | (p[2] as u64) << 32
                        | (p[5] as u64) << 24
                        | (p[4] as u64) << 16
                        | (p[7] as u64) << 8
                        | (p[6] as u64);
                    *pos += 8;
                    br.cache_avail += 64;
                    return true;
                }
            }
            3 => {
                if avail >= 6 {
                    let p = &inp[*pos..];
                    br.cache_buffer = (br.cache_buffer << 48)
                        | (p[1] as u64) << 40
                        | (p[0] as u64) << 32
                        | (p[3] as u64) << 24
                        | (p[2] as u64) << 16
                        | (p[5] as u64) << 8
                        | (p[4] as u64);
                    *pos += 6;
                    br.cache_avail += 48;
                    return true;
                }
            }
            0 => return true,
            _ => {}
        }
        if avail < 2 {
            if avail == 1 {
                br.odd = inp[*pos];
                *pos += 1;
                br.have_odd = true;
            }
            return false;
        }
        br.cache_buffer = (br.cache_buffer << 16) | archive_le16dec(&inp[*pos..]) as u64;
        *pos += 2;
        br.cache_avail += 16;
        n -= 16;
    }
}

fn br_read_ahead(inp: &[u8], pos: &mut usize, br: &mut LzxBr, n: i32) -> bool {
    (br_has(br, n) || br_fillup(inp, pos, br)) || br_has(br, n)
}

/// C: lzx_br_fixup
fn br_fixup(inp: &[u8], pos: &mut usize, br: &mut LzxBr) {
    let n = 64 - br.cache_avail;
    if br.have_odd && n >= 16 && inp.len() - *pos > 0 {
        br.cache_buffer = (br.cache_buffer << 16) | ((inp[*pos] as u64) << 8) | br.odd as u64;
        *pos += 1;
        br.cache_avail += 16;
        br.have_odd = false;
    }
}

/// C: lzx_decode_huffman
fn huffman_decode(hf: &Huffman, rbits: u32) -> i32 {
    let c = hf.tbl.get(rbits as usize).copied().unwrap_or(0) as i32;
    if c < hf.len_size {
        c
    } else {
        0
    }
}

/// C: lzx_huffman_init
fn huffman_init(hf: &mut Huffman, len_size: usize, tbl_bits: i32) {
    if hf.bitlen.is_empty() || hf.len_size != len_size as i32 {
        hf.bitlen = vec![0; len_size];
        hf.len_size = len_size as i32;
    } else {
        for b in hf.bitlen.iter_mut().take(len_size) {
            *b = 0;
        }
    }
    if hf.tbl.is_empty() {
        hf.tbl = vec![0; 1usize << tbl_bits];
        hf.tbl_bits = tbl_bits;
    }
}

/// C: lzx_make_huffman_table
fn make_huffman_table(hf: &mut Huffman) -> bool {
    let mut bitptn = [0i32; 17];
    let mut weight = [0i32; 17];
    let mut maxbits = 0;
    let mut ptn: i32 = 0;
    let mut w: i32 = 1 << 15;
    for i in 1..=16usize {
        bitptn[i] = ptn;
        weight[i] = w;
        if hf.freq[i] != 0 {
            ptn = ptn.wrapping_add(hf.freq[i].wrapping_mul(w));
            maxbits = i as i32;
        }
        w >>= 1;
    }
    if (ptn & 0xffff) != 0 || maxbits > hf.tbl_bits {
        return false;
    }
    hf.max_bits = maxbits;
    if maxbits < 16 {
        let ebits = 16 - maxbits;
        for i in 1..=(maxbits as usize) {
            bitptn[i] >>= ebits;
            weight[i] >>= ebits;
        }
    }
    let tbl_size = 1i32 << hf.tbl_bits;
    hf.tree_used = 0;
    for i in 0..hf.len_size as usize {
        let len = hf.bitlen[i] as i32;
        if len == 0 {
            continue;
        }
        if len > tbl_size {
            return false;
        }
        let ptn = bitptn[len as usize];
        let cnt = weight[len as usize];
        bitptn[len as usize] = ptn + cnt;
        if ptn + cnt > tbl_size {
            return false;
        }
        for k in 0..cnt {
            hf.tbl[(ptn + k) as usize] = i as u16;
        }
    }
    true
}

impl Lzx {
    /// C: lzx_decode_init
    fn decode_init(&mut self, w_bits: i32) -> i32 {
        self.error = ARCHIVE_FAILED;
        if !(SLOT_BASE..=SLOT_MAX).contains(&w_bits) {
            return ARCHIVE_FAILED;
        }
        self.error = ARCHIVE_FATAL;

        let w_size = self.w_size;
        let w_slot = SLOTS[(w_bits - SLOT_BASE) as usize];
        self.w_size = 1i32 << w_bits;
        self.w_mask = self.w_size - 1;
        if self.w_buff.is_empty() || w_size != self.w_size {
            self.w_buff = vec![0; self.w_size as usize];
            self.pos_tbl = vec![LzxPos::default(); w_slot as usize];
        }

        let mut base_inc = [0i32; 18];
        for (footer, b) in base_inc.iter_mut().enumerate() {
            *b = 1 << footer;
        }
        let mut base = 0;
        let mut footer = 0;
        for slot in 0..w_slot {
            if footer == 0 {
                base = slot;
            } else {
                base += base_inc[footer as usize];
            }
            if footer < 17 {
                footer = -2;
                let mut n = base;
                while n != 0 {
                    footer += 1;
                    n >>= 1;
                }
                if footer <= 0 {
                    footer = 0;
                }
            }
            self.pos_tbl[slot as usize] = LzxPos {
                base,
                footer_bits: footer,
            };
        }

        self.w_pos = 0;
        self.state = 0;
        self.br.cache_buffer = 0;
        self.br.cache_avail = 0;
        self.r0 = 1;
        self.r1 = 1;
        self.r2 = 1;

        huffman_init(&mut self.at, 8, 8);
        huffman_init(&mut self.pt, 20, 10);
        huffman_init(&mut self.mt, 256 + ((w_slot as usize) << 3), 16);
        huffman_init(&mut self.lt, 249, 16);

        self.error = 0;
        ARCHIVE_OK
    }

    /// C: lzx_cleanup_bitstream
    fn cleanup_bitstream(&mut self) {
        self.br.cache_avail = 0;
        self.br.have_odd = false;
    }

    /// C: lzx_translation
    fn translation(&self, p: &mut [u8], size: usize, offset: u32) {
        if self.translation == 0 || size <= 10 {
            return;
        }
        let end = size - 10;
        let mut b = 0usize;
        while b < end {
            match p[b..end].iter().position(|&x| x == 0xE8) {
                None => break,
                Some(k) => b += k,
            }
            let i = b;
            let cp = offset.wrapping_add(i as u32) as i32;
            let value = archive_le32dec(&p[b + 1..]) as i32;
            if value >= cp.wrapping_neg() && value < self.translation_size as i32 {
                let displacement = if value >= 0 {
                    value.wrapping_sub(cp)
                } else {
                    value.wrapping_add(self.translation_size as i32)
                };
                archive_le32enc(&mut p[b + 1..], displacement as u32);
            }
            b += 5;
        }
    }

    /// C: lzx_decode
    fn decode(&mut self, io: &mut Io, last: bool) -> i32 {
        if self.error != 0 {
            return self.error;
        }
        let avail_in = io.avail_in();
        {
            let inp = io.inp;
            br_fixup(inp, &mut io.in_pos, &mut self.br);
        }
        let mut r;
        loop {
            if self.state < ST_MAIN {
                r = self.read_blocks(io, last);
            } else {
                let start = io.out_pos;
                r = self.decode_blocks(io, last);
                self.total_out += (io.out_pos - start) as i64;
            }
            if r != 100 {
                break;
            }
        }
        self.total_in += (avail_in - io.avail_in()) as i64;
        r
    }

    /// C: lzx_read_pre_tree
    fn read_pre_tree(&mut self, io: &mut Io) -> bool {
        if self.loop_ == 0 {
            self.pt.freq = [0; 17];
        }
        let inp = io.inp;
        let mut i = self.loop_;
        while i < self.pt.len_size {
            if !br_read_ahead(inp, &mut io.in_pos, &mut self.br, 4) {
                self.loop_ = i;
                return false;
            }
            let v = br_bits(&self.br, 4) as u8;
            self.pt.bitlen[i as usize] = v;
            self.pt.freq[v as usize] += 1;
            br_consume(&mut self.br, 4);
            i += 1;
        }
        self.loop_ = i;
        true
    }

    /// C: lzx_read_bitlen. `which`: 0 = main tree, 1 = length tree.
    fn read_bitlen(&mut self, io: &mut Io, which: u8, end: i32) -> i32 {
        let inp = io.inp;
        let mut i = self.loop_;
        let d = if which == 0 {
            &mut self.mt
        } else {
            &mut self.lt
        };
        let br = &mut self.br;
        let pt = &self.pt;
        if i == 0 {
            d.freq = [0; 17];
        }
        let mut ret = 0;
        let end = if end < 0 { d.len_size } else { end };
        let pt_max = pt.max_bits;
        'outer: {
            while i < end {
                self.loop_ = i;
                if !br_read_ahead(inp, &mut io.in_pos, br, pt_max) {
                    break 'outer;
                }
                let rbits = br_bits(br, pt_max);
                let mut c = huffman_decode(pt, rbits);
                match c {
                    17 => {
                        if !br_read_ahead(inp, &mut io.in_pos, br, pt.bitlen[c as usize] as i32 + 4)
                        {
                            break 'outer;
                        }
                        br_consume(br, pt.bitlen[c as usize] as i32);
                        let same = br_bits(br, 4) as i32 + 4;
                        if i + same > end {
                            return -1;
                        }
                        br_consume(br, 4);
                        for _ in 0..same {
                            d.bitlen[i as usize] = 0;
                            i += 1;
                        }
                    }
                    18 => {
                        if !br_read_ahead(inp, &mut io.in_pos, br, pt.bitlen[c as usize] as i32 + 5)
                        {
                            break 'outer;
                        }
                        br_consume(br, pt.bitlen[c as usize] as i32);
                        let same = br_bits(br, 5) as i32 + 20;
                        if i + same > end {
                            return -1;
                        }
                        br_consume(br, 5);
                        for k in 0..same {
                            d.bitlen[(i + k) as usize] = 0;
                        }
                        i += same;
                    }
                    19 => {
                        if !br_read_ahead(
                            inp,
                            &mut io.in_pos,
                            br,
                            pt.bitlen[c as usize] as i32 + 1 + pt_max,
                        ) {
                            break 'outer;
                        }
                        br_consume(br, pt.bitlen[c as usize] as i32);
                        let same = br_bits(br, 1) as i32 + 4;
                        if i + same > end {
                            return -1;
                        }
                        br_consume(br, 1);
                        let rbits = br_bits(br, pt_max);
                        c = huffman_decode(pt, rbits);
                        br_consume(br, pt.bitlen[c as usize] as i32);
                        c = (d.bitlen[i as usize] as i32 - c + 17) % 17;
                        if c < 0 {
                            return -1;
                        }
                        for _ in 0..same {
                            d.bitlen[i as usize] = c as u8;
                            i += 1;
                        }
                        d.freq[c as usize] += same;
                    }
                    _ => {
                        br_consume(br, pt.bitlen[c as usize] as i32);
                        c = (d.bitlen[i as usize] as i32 - c + 17) % 17;
                        if c < 0 {
                            return -1;
                        }
                        d.freq[c as usize] += 1;
                        d.bitlen[i as usize] = c as u8;
                        i += 1;
                    }
                }
            }
            ret = 1;
        }
        self.loop_ = i;
        ret
    }

    /// C: lzx_read_blocks
    fn read_blocks(&mut self, io: &mut Io, last: bool) -> i32 {
        let inp = io.inp;
        macro_rules! fail {
            () => {{
                self.error = ARCHIVE_FAILED;
                return ARCHIVE_FAILED;
            }};
        }
        macro_rules! need_input {
            ($st:expr) => {{
                self.state = $st;
                if last {
                    fail!();
                }
                return ARCHIVE_OK;
            }};
        }
        loop {
            let mut cur = self.state;
            // Each arm falls through by assigning `cur` and `continue 'fall`.
            'fall: loop {
                match cur {
                    ST_RD_TRANSLATION => {
                        if !br_read_ahead(inp, &mut io.in_pos, &mut self.br, 1) {
                            need_input!(ST_RD_TRANSLATION);
                        }
                        self.translation = br_bits(&self.br, 1) as u8;
                        br_consume(&mut self.br, 1);
                        cur = ST_RD_TRANSLATION_SIZE;
                        continue 'fall;
                    }
                    ST_RD_TRANSLATION_SIZE => {
                        if self.translation != 0 {
                            if !br_read_ahead(inp, &mut io.in_pos, &mut self.br, 32) {
                                need_input!(ST_RD_TRANSLATION_SIZE);
                            }
                            self.translation_size = br_bits(&self.br, 16);
                            br_consume(&mut self.br, 16);
                            self.translation_size <<= 16;
                            self.translation_size |= br_bits(&self.br, 16);
                            br_consume(&mut self.br, 16);
                        }
                        cur = ST_RD_BLOCK_TYPE;
                        continue 'fall;
                    }
                    ST_RD_BLOCK_TYPE => {
                        if !br_read_ahead(inp, &mut io.in_pos, &mut self.br, 3) {
                            need_input!(ST_RD_BLOCK_TYPE);
                        }
                        self.block_type = br_bits(&self.br, 3) as i8;
                        br_consume(&mut self.br, 3);
                        match self.block_type {
                            VERBATIM_BLOCK | ALIGNED_OFFSET_BLOCK | UNCOMPRESSED_BLOCK => {}
                            _ => fail!(),
                        }
                        cur = ST_RD_BLOCK_SIZE;
                        continue 'fall;
                    }
                    ST_RD_BLOCK_SIZE => {
                        if !br_read_ahead(inp, &mut io.in_pos, &mut self.br, 24) {
                            need_input!(ST_RD_BLOCK_SIZE);
                        }
                        self.block_size = br_bits(&self.br, 8) as usize;
                        br_consume(&mut self.br, 8);
                        self.block_size <<= 16;
                        self.block_size |= br_bits(&self.br, 16) as usize;
                        br_consume(&mut self.br, 16);
                        if self.block_size == 0 {
                            fail!();
                        }
                        self.block_bytes_avail = self.block_size;
                        if self.block_type != UNCOMPRESSED_BLOCK {
                            self.state = if self.block_type == VERBATIM_BLOCK {
                                ST_RD_VERBATIM
                            } else {
                                ST_RD_ALIGNED_OFFSET
                            };
                            break 'fall; // outer loop re-dispatches on self.state
                        }
                        cur = ST_RD_ALIGNMENT;
                        continue 'fall;
                    }
                    ST_RD_ALIGNMENT => {
                        if self.br.cache_avail & 0x0f != 0 {
                            self.br.cache_avail &= !0x0f;
                        } else if br_read_ahead(inp, &mut io.in_pos, &mut self.br, 16) {
                            br_consume(&mut self.br, 16);
                        } else {
                            need_input!(ST_RD_ALIGNMENT);
                        }
                        self.rbytes_avail = 0;
                        self.state = ST_RD_R0;
                        cur = ST_RD_R0;
                        continue 'fall;
                    }
                    ST_RD_R0 | ST_RD_R1 | ST_RD_R2 => {
                        loop {
                            if br_has(&self.br, 32) {
                                let u = br_bits(&self.br, 16) as u16;
                                br_consume(&mut self.br, 16);
                                archive_le16enc(&mut self.rbytes, u);
                                let u = br_bits(&self.br, 16) as u16;
                                br_consume(&mut self.br, 16);
                                archive_le16enc(&mut self.rbytes[2..], u);
                                self.rbytes_avail = 4;
                            } else if br_has(&self.br, 16) {
                                let u = br_bits(&self.br, 16) as u16;
                                br_consume(&mut self.br, 16);
                                archive_le16enc(&mut self.rbytes, u);
                                self.rbytes_avail = 2;
                            }
                            if self.rbytes_avail < 4 && self.br.have_odd {
                                self.rbytes[self.rbytes_avail as usize] = self.br.odd;
                                self.rbytes_avail += 1;
                                self.br.have_odd = false;
                            }
                            while self.rbytes_avail < 4 {
                                if io.avail_in() == 0 {
                                    if last {
                                        fail!();
                                    }
                                    return ARCHIVE_OK;
                                }
                                self.rbytes[self.rbytes_avail as usize] = inp[io.in_pos];
                                self.rbytes_avail += 1;
                                io.in_pos += 1;
                            }
                            self.rbytes_avail = 0;
                            let v = archive_le32dec(&self.rbytes) as i32;
                            if self.state == ST_RD_R0 {
                                self.r0 = v;
                                if self.r0 < 0 {
                                    fail!();
                                }
                                self.state = ST_RD_R1;
                            } else if self.state == ST_RD_R1 {
                                self.r1 = v;
                                if self.r1 < 0 {
                                    fail!();
                                }
                                self.state = ST_RD_R2;
                            } else if self.state == ST_RD_R2 {
                                self.r2 = v;
                                if self.r2 < 0 {
                                    fail!();
                                }
                                self.state = ST_COPY_UNCOMP1;
                            }
                            if self.state == ST_COPY_UNCOMP1 {
                                break;
                            }
                        }
                        cur = ST_COPY_UNCOMP1;
                        continue 'fall;
                    }
                    ST_COPY_UNCOMP1 => {
                        while self.block_bytes_avail != 0 {
                            if io.avail_out() == 0 {
                                return ARCHIVE_OK;
                            }
                            if io.avail_in() == 0 {
                                if last {
                                    fail!();
                                }
                                return ARCHIVE_OK;
                            }
                            let mut l = self.block_bytes_avail as i64;
                            if l > (self.w_size - self.w_pos) as i64 {
                                l = (self.w_size - self.w_pos) as i64;
                            }
                            if l > io.avail_out() as i64 {
                                l = io.avail_out() as i64;
                            }
                            if l > io.avail_in() as i64 {
                                l = io.avail_in() as i64;
                            }
                            let l = l as usize;
                            let src = &inp[io.in_pos..io.in_pos + l];
                            io.out[io.out_pos..io.out_pos + l].copy_from_slice(src);
                            let wp = self.w_pos as usize;
                            self.w_buff[wp..wp + l].copy_from_slice(src);
                            io.in_pos += l;
                            io.out_pos += l;
                            self.total_out += l as i64;
                            self.w_pos = (self.w_pos + l as i32) & self.w_mask;
                            self.block_bytes_avail -= l;
                        }
                        cur = ST_COPY_UNCOMP2;
                        continue 'fall;
                    }
                    ST_COPY_UNCOMP2 => {
                        if self.block_size & 1 != 0 {
                            if io.avail_in() == 0 {
                                need_input!(ST_COPY_UNCOMP2);
                            }
                            io.in_pos += 1;
                        }
                        self.state = ST_RD_BLOCK_TYPE;
                        return ARCHIVE_EOF;
                    }
                    ST_RD_ALIGNED_OFFSET => {
                        if !br_read_ahead(inp, &mut io.in_pos, &mut self.br, 3 * self.at.len_size) {
                            need_input!(ST_RD_ALIGNED_OFFSET);
                        }
                        self.at.freq = [0; 17];
                        for i in 0..self.at.len_size as usize {
                            let v = br_bits(&self.br, 3) as u8;
                            self.at.bitlen[i] = v;
                            self.at.freq[v as usize] += 1;
                            br_consume(&mut self.br, 3);
                        }
                        if !make_huffman_table(&mut self.at) {
                            fail!();
                        }
                        cur = ST_RD_VERBATIM;
                        continue 'fall;
                    }
                    ST_RD_VERBATIM => {
                        self.loop_ = 0;
                        cur = ST_RD_PRE_MAIN_TREE_256;
                        continue 'fall;
                    }
                    ST_RD_PRE_MAIN_TREE_256 => {
                        if !self.read_pre_tree(io) {
                            need_input!(ST_RD_PRE_MAIN_TREE_256);
                        }
                        if !make_huffman_table(&mut self.pt) {
                            fail!();
                        }
                        self.loop_ = 0;
                        cur = ST_MAIN_TREE_256;
                        continue 'fall;
                    }
                    ST_MAIN_TREE_256 => {
                        let r = self.read_bitlen(io, 0, 256);
                        if r < 0 {
                            fail!();
                        } else if r == 0 {
                            need_input!(ST_MAIN_TREE_256);
                        }
                        self.loop_ = 0;
                        cur = ST_RD_PRE_MAIN_TREE_REM;
                        continue 'fall;
                    }
                    ST_RD_PRE_MAIN_TREE_REM => {
                        if !self.read_pre_tree(io) {
                            need_input!(ST_RD_PRE_MAIN_TREE_REM);
                        }
                        if !make_huffman_table(&mut self.pt) {
                            fail!();
                        }
                        self.loop_ = 256;
                        cur = ST_MAIN_TREE_REM;
                        continue 'fall;
                    }
                    ST_MAIN_TREE_REM => {
                        let r = self.read_bitlen(io, 0, -1);
                        if r < 0 {
                            fail!();
                        } else if r == 0 {
                            need_input!(ST_MAIN_TREE_REM);
                        }
                        if !make_huffman_table(&mut self.mt) {
                            fail!();
                        }
                        self.loop_ = 0;
                        cur = ST_RD_PRE_LENGTH_TREE;
                        continue 'fall;
                    }
                    ST_RD_PRE_LENGTH_TREE => {
                        if !self.read_pre_tree(io) {
                            need_input!(ST_RD_PRE_LENGTH_TREE);
                        }
                        if !make_huffman_table(&mut self.pt) {
                            fail!();
                        }
                        self.loop_ = 0;
                        cur = ST_LENGTH_TREE;
                        continue 'fall;
                    }
                    ST_LENGTH_TREE => {
                        let r = self.read_bitlen(io, 1, -1);
                        if r < 0 {
                            fail!();
                        } else if r == 0 {
                            need_input!(ST_LENGTH_TREE);
                        }
                        if !make_huffman_table(&mut self.lt) {
                            fail!();
                        }
                        self.state = ST_MAIN;
                        return 100;
                    }
                    _ => {
                        // C: no case matches (state >= ST_MAIN never reaches here);
                        // the for(;;) would spin. Treat as failure.
                        fail!();
                    }
                }
            }
        }
    }

    /// C: lzx_decode_blocks
    fn decode_blocks(&mut self, io: &mut Io, last: bool) -> i32 {
        let inp = io.inp;
        let mut bre = self.br;
        let at_max_bits = self.at.max_bits;
        let lt_max_bits = self.lt.max_bits;
        let mt_max_bits = self.mt.max_bits;
        let mut noutp = io.out_pos;
        let endp = io.out.len();
        let mut block_bytes_avail = self.block_bytes_avail;
        let mut c: i32;
        let mut copy_len = self.copy_len;
        let mut copy_pos = self.copy_pos;
        let mut w_pos = self.w_pos;
        let w_mask = self.w_mask;
        let w_size = self.w_size;
        let mut length_header = self.length_header;
        let mut offset_bits = self.offset_bits;
        let mut position_slot = self.position_slot;
        let mut r0 = self.r0;
        let mut r1 = self.r1;
        let mut r2 = self.r2;
        let mut state = self.state;
        let block_type = self.block_type;
        let mut cur = state;

        macro_rules! next_data {
            () => {{
                self.br = bre;
                self.block_bytes_avail = block_bytes_avail;
                self.copy_len = copy_len;
                self.copy_pos = copy_pos;
                self.length_header = length_header;
                self.offset_bits = offset_bits;
                self.position_slot = position_slot;
                self.r0 = r0;
                self.r1 = r1;
                self.r2 = r2;
                self.state = state;
                self.w_pos = w_pos;
                io.out_pos = noutp;
                return ARCHIVE_OK;
            }};
        }
        macro_rules! fail {
            () => {{
                self.error = ARCHIVE_FAILED;
                return ARCHIVE_FAILED;
            }};
        }

        loop {
            match cur {
                ST_MAIN => {
                    loop {
                        if block_bytes_avail == 0 {
                            self.state = ST_RD_BLOCK_TYPE;
                            self.br = bre;
                            self.block_bytes_avail = block_bytes_avail;
                            self.copy_len = copy_len;
                            self.copy_pos = copy_pos;
                            self.length_header = length_header;
                            self.position_slot = position_slot;
                            self.r0 = r0;
                            self.r1 = r1;
                            self.r2 = r2;
                            self.w_pos = w_pos;
                            io.out_pos = noutp;
                            return ARCHIVE_EOF;
                        }
                        if noutp >= endp {
                            next_data!();
                        }
                        if !br_read_ahead(inp, &mut io.in_pos, &mut bre, mt_max_bits) {
                            if !last {
                                next_data!();
                            }
                            c = huffman_decode(&self.mt, br_bits_forced(&bre, mt_max_bits));
                            br_consume(&mut bre, self.mt.bitlen[c as usize] as i32);
                            if !br_has(&bre, 0) {
                                fail!();
                            }
                        } else {
                            c = huffman_decode(&self.mt, br_bits(&bre, mt_max_bits));
                            br_consume(&mut bre, self.mt.bitlen[c as usize] as i32);
                        }
                        if c > 255 {
                            break;
                        }
                        self.w_buff[w_pos as usize] = c as u8;
                        w_pos = (w_pos + 1) & w_mask;
                        io.out[noutp] = c as u8;
                        noutp += 1;
                        block_bytes_avail -= 1;
                    }
                    c -= 256;
                    length_header = c & 7;
                    position_slot = c >> 3;
                    cur = ST_LENGTH;
                    continue;
                }
                ST_LENGTH => {
                    if length_header == 7 {
                        if !br_read_ahead(inp, &mut io.in_pos, &mut bre, lt_max_bits) {
                            if !last {
                                state = ST_LENGTH;
                                next_data!();
                            }
                            c = huffman_decode(&self.lt, br_bits_forced(&bre, lt_max_bits));
                            br_consume(&mut bre, self.lt.bitlen[c as usize] as i32);
                            if !br_has(&bre, 0) {
                                fail!();
                            }
                        } else {
                            c = huffman_decode(&self.lt, br_bits(&bre, lt_max_bits));
                            br_consume(&mut bre, self.lt.bitlen[c as usize] as i32);
                        }
                        copy_len = c + 7 + 2;
                    } else {
                        copy_len = length_header + 2;
                    }
                    if (copy_len as usize) > block_bytes_avail {
                        fail!();
                    }
                    match position_slot {
                        0 => {
                            copy_pos = r0;
                            state = ST_REAL_POS;
                            cur = state;
                            continue;
                        }
                        1 => {
                            copy_pos = r1;
                            r1 = r0;
                            r0 = copy_pos;
                            state = ST_REAL_POS;
                            cur = state;
                            continue;
                        }
                        2 => {
                            copy_pos = r2;
                            r2 = r0;
                            r0 = copy_pos;
                            state = ST_REAL_POS;
                            cur = state;
                            continue;
                        }
                        _ => {
                            offset_bits = self
                                .pos_tbl
                                .get(position_slot as usize)
                                .map_or(0, |p| p.footer_bits);
                        }
                    }
                    cur = ST_OFFSET;
                    continue;
                }
                ST_OFFSET => {
                    if block_type == ALIGNED_OFFSET_BLOCK && offset_bits >= 3 {
                        let offbits = offset_bits - 3;
                        if !br_read_ahead(inp, &mut io.in_pos, &mut bre, offbits) {
                            state = ST_OFFSET;
                            if last {
                                fail!();
                            }
                            next_data!();
                        }
                        copy_pos = (br_bits(&bre, offbits) << 3) as i32;
                        if !br_read_ahead(inp, &mut io.in_pos, &mut bre, offbits + at_max_bits) {
                            if !last {
                                state = ST_OFFSET;
                                next_data!();
                            }
                            br_consume(&mut bre, offbits);
                            c = huffman_decode(&self.at, br_bits_forced(&bre, at_max_bits));
                            br_consume(&mut bre, self.at.bitlen[c as usize] as i32);
                            if !br_has(&bre, 0) {
                                fail!();
                            }
                        } else {
                            br_consume(&mut bre, offbits);
                            c = huffman_decode(&self.at, br_bits(&bre, at_max_bits));
                            br_consume(&mut bre, self.at.bitlen[c as usize] as i32);
                        }
                        copy_pos = copy_pos.wrapping_add(c);
                    } else {
                        if !br_read_ahead(inp, &mut io.in_pos, &mut bre, offset_bits) {
                            state = ST_OFFSET;
                            if last {
                                fail!();
                            }
                            next_data!();
                        }
                        copy_pos = br_bits(&bre, offset_bits) as i32;
                        br_consume(&mut bre, offset_bits);
                    }
                    let base = self
                        .pos_tbl
                        .get(position_slot as usize)
                        .map_or(0, |p| p.base);
                    copy_pos = copy_pos.wrapping_add(base - 2);
                    r2 = r1;
                    r1 = r0;
                    r0 = copy_pos;
                    cur = ST_REAL_POS;
                    continue;
                }
                ST_REAL_POS => {
                    copy_pos = w_pos.wrapping_sub(copy_pos) & w_mask;
                    cur = ST_COPY;
                    continue;
                }
                ST_COPY => {
                    loop {
                        let mut l = copy_len;
                        if copy_pos > w_pos {
                            if l > w_size - copy_pos {
                                l = w_size - copy_pos;
                            }
                        } else if l > w_size - w_pos {
                            l = w_size - w_pos;
                        }
                        if noutp + l as usize >= endp {
                            l = (endp - noutp) as i32;
                        }
                        let l_u = l as usize;
                        let (cp, wp) = (copy_pos as usize, w_pos as usize);
                        for li in 0..l_u {
                            let v = self.w_buff[cp + li];
                            self.w_buff[wp + li] = v;
                            io.out[noutp + li] = v;
                        }
                        noutp += l_u;
                        copy_pos = (copy_pos + l) & w_mask;
                        w_pos = (w_pos + l) & w_mask;
                        block_bytes_avail = block_bytes_avail.wrapping_sub(l_u);
                        if copy_len <= l {
                            break;
                        }
                        copy_len -= l;
                        if noutp >= endp {
                            state = ST_COPY;
                            next_data!();
                        }
                    }
                    state = ST_MAIN;
                    cur = state;
                    continue;
                }
                _ => {
                    // C: switch with no matching case just loops; never reached with valid state.
                    fail!();
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Cabinet structures
// ---------------------------------------------------------------------------------------------

const COMPRESSION_NAME: [&str; 4] = ["NONE", "MSZIP", "Quantum", "LZX"];

const COMPTYPE_NONE: u16 = 0x0000;
const COMPTYPE_MSZIP: u16 = 0x0001;
#[allow(dead_code)]
const COMPTYPE_QUANTUM: u16 = 0x0002;
const COMPTYPE_LZX: u16 = 0x0003;

const I_FOLD_CONTINUED_FROM_PREV: u16 = 0xFFFD;
const I_FOLD_CONTINUED_TO_NEXT: u16 = 0xFFFE;
const I_FOLD_CONTINUED_PREV_AND_NEXT: u16 = 0xFFFF;

const ATTR_RDONLY: u8 = 0x01;
const ATTR_NAME_IS_UTF: u8 = 0x80;

const PREV_CABINET: u16 = 0x0001;
const NEXT_CABINET: u16 = 0x0002;
const RESERVE_PRESENT: u16 = 0x0004;

#[derive(Default)]
struct CfData {
    sum: u32,
    compressed_size: u16,
    compressed_bytes_remaining: u16,
    uncompressed_size: u16,
    uncompressed_bytes_remaining: u16,
    uncompressed_avail: u16,
    read_offset: u16,
    unconsumed: i64,
    memimage: Vec<u8>,
    sum_calculated: u32,
    sum_extra: [u8; 4],
    sum_extra_avail: i32,
    /// C: `sum_ptr != NULL` (the bytes are re-read from the stream front when summed).
    sum_ptr: bool,
}

#[derive(Default)]
struct CfFolder {
    cfdata_offset_in_cab: u32,
    cfdata_count: u16,
    comptype: u16,
    compdata: u16,
    compname: &'static str,
    cfdata: CfData,
    cfdata_index: i32,
    decompress_init: bool,
}

#[derive(Default)]
struct CfFile {
    uncompressed_size: u32,
    offset: u32,
    mtime: i64,
    folder: u16,
    attr: u8,
    pathname: Vec<u8>,
}

#[derive(Default)]
struct CfHeader {
    total_bytes: u32,
    files_offset: u32,
    folder_count: u16,
    file_count: u16,
    flags: u16,
    setid: u16,
    cabinet: u16,
    major: u8,
    minor: u8,
    cffolder: u8,
    cfdata: u8,
    folder_array: Vec<CfFolder>,
    file_array: Vec<CfFile>,
    file_index: usize,
}

/// Where the bytes returned by `cab_read_ahead_cfdata` live.
#[derive(Clone, Copy)]
enum Ptr {
    Null,
    /// The front of the read-ahead stream.
    Stream,
    /// `uncompressed_buffer + offset`.
    Buf(usize),
}

struct Cab {
    entry_offset: i64,
    entry_bytes_remaining: i64,
    entry_unconsumed: i64,
    entry_cffolder: Option<usize>,
    entry_cffile: usize,
    /// `entry_cfdata != NULL` (it always points at the entry folder's `cfdata`).
    entry_cfdata: bool,

    cab_offset: i64,
    cfheader: CfHeader,

    found_header: bool,
    end_of_archive: bool,
    end_of_entry: bool,
    end_of_entry_cleanup: bool,
    read_data_invoked: bool,
    bytes_skipped: i64,

    uncompressed_buffer: Vec<u8>,

    sconv: Option<StringConv>,
    sconv_utf8: Option<StringConv>,

    stream: Option<Inflater>,
    xstrm: Lzx,
}

/// C: archive_read_support_format_cab
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_cab"
    );
    let cab = Cab {
        entry_offset: 0,
        entry_bytes_remaining: 0,
        entry_unconsumed: 0,
        entry_cffolder: None,
        entry_cffile: 0,
        entry_cfdata: false,
        cab_offset: 0,
        cfheader: CfHeader::default(),
        found_header: false,
        end_of_archive: false,
        end_of_entry: false,
        end_of_entry_cleanup: false,
        read_data_invoked: false,
        bytes_skipped: 0,
        uncompressed_buffer: Vec::new(),
        sconv: None,
        sconv_utf8: None,
        stream: None,
        xstrm: Lzx::default(),
    };
    let r = ar.register_format("cab", Box::new(cab));
    let _ = r;
    Status::Ok
}

/// C: find_cab_magic
fn find_cab_magic(p: &[u8]) -> usize {
    match p[4] {
        0 => {
            if &p[..8] == b"MSCF\0\0\0\0" {
                return 0;
            }
            5
        }
        b'F' => 1,
        b'C' => 2,
        b'S' => 3,
        b'M' => 4,
        _ => 5,
    }
}

/// C: truncated_error
fn truncated_error(ar: &mut ArchiveRead) -> i32 {
    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated CAB header");
    ARCHIVE_FATAL
}

/// C: cab_strnlen (-1 = invalid)
fn cab_strnlen(p: &[u8], maxlen: usize) -> isize {
    let mut i = 0usize;
    while i <= maxlen {
        match p.get(i) {
            Some(0) | None => break,
            _ => {}
        }
        i += 1;
    }
    if i > maxlen {
        return -1;
    }
    i as isize
}

/// C: cab_convert_path_separator_1
fn cab_convert_path_separator_1(fn_: &mut [u8], attr: u8) -> i32 {
    let mut mb = false;
    let mut i = 0usize;
    while i < fn_.len() {
        if fn_[i] == b'\\' {
            if mb {
                break;
            }
            fn_[i] = b'/';
            mb = false;
        } else {
            mb = fn_[i] & 0x80 != 0 && attr & ATTR_NAME_IS_UTF == 0;
        }
        i += 1;
    }
    if i == fn_.len() {
        0
    } else {
        -1
    }
}

/// C: cab_convert_path_separator_2
fn cab_convert_path_separator_2(entry: &mut Entry) {
    if let Some(wp) = entry.pathname_w() {
        let ws: Vec<u32> = wp
            .iter()
            .map(|&c| if c == '\\' as u32 { '/' as u32 } else { c })
            .collect();
        entry.copy_pathname_w(&ws);
    }
}

/// C: cab_dos_time
fn cab_dos_time(p: &[u8]) -> i64 {
    let ms_date = archive_le16dec(p) as i32;
    let ms_time = archive_le16dec(&p[2..]) as i32;
    let mut ts = Tm {
        tm_year: ((ms_date >> 9) & 0x7f) + 80,
        tm_mon: ((ms_date >> 5) & 0x0f) - 1,
        tm_mday: ms_date & 0x1f,
        tm_hour: (ms_time >> 11) & 0x1f,
        tm_min: (ms_time >> 5) & 0x3f,
        tm_sec: (ms_time << 1) & 0x3e,
        tm_isdst: -1,
        ..Tm::default()
    };
    mktime(&mut ts).unwrap_or(-1)
}

/// C: cab_checksum_cfdata_4
fn cab_checksum_cfdata_4(p: &[u8], bytes: usize, seed: u32) -> u32 {
    let mut sum = seed;
    for k in 0..bytes / 4 {
        sum ^= archive_le32dec(&p[k * 4..]);
    }
    sum
}

/// C: cab_checksum_cfdata
fn cab_checksum_cfdata(p: &[u8], bytes: usize, seed: u32) -> u32 {
    let mut sum = cab_checksum_cfdata_4(p, bytes, seed);
    let mut b = bytes & !3;
    let mut t: u32 = 0;
    match bytes & 3 {
        3 => {
            t |= (p[b] as u32) << 16;
            b += 1;
            t |= (p[b] as u32) << 8;
            b += 1;
            t |= p[b] as u32;
        }
        2 => {
            t |= (p[b] as u32) << 8;
            b += 1;
            t |= p[b] as u32;
        }
        1 => t |= p[b] as u32,
        _ => {}
    }
    sum ^= t;
    sum
}

impl Cab {
    fn fidx(&self) -> usize {
        self.entry_cffolder.unwrap_or(0)
    }

    fn cfd(&mut self) -> &mut CfData {
        let i = self.fidx();
        &mut self.cfheader.folder_array[i].cfdata
    }

    fn folder(&mut self) -> &mut CfFolder {
        let i = self.fidx();
        &mut self.cfheader.folder_array[i]
    }

    fn entry_file_folder(&self) -> u16 {
        self.cfheader.file_array[self.entry_cffile].folder
    }

    /// C: cab_skip_sfx
    fn cab_skip_sfx(&mut self, ar: &mut ArchiveRead) -> i32 {
        let mut window: usize = 4096;
        loop {
            let a = ar.read_ahead(window);
            let h = match a.data {
                None => {
                    window >>= 1;
                    if window < 128 {
                        ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Couldn't find out CAB header");
                        return ARCHIVE_FATAL;
                    }
                    continue;
                }
                Some(h) => h,
            };
            let bytes = h.len();
            let mut p = 0usize;
            let mut found = false;
            while p + 8 < bytes {
                let next = find_cab_magic(&h[p..]);
                if next == 0 {
                    found = true;
                    break;
                }
                p += next;
            }
            ar.read_consume(p as i64);
            if found {
                return ARCHIVE_OK;
            }
        }
    }

    /// C: cab_read_header
    fn cab_read_header(&mut self, ar: &mut ArchiveRead) -> i32 {
        ar.archive.archive_format = ARCHIVE_FORMAT_CAB;
        if ar.archive.archive_format_name.is_none() {
            ar.archive.archive_format_name = Some(Cow::Borrowed("CAB"));
        }

        let mut ph = [0u8; 42];
        match ar.read_ahead(42).data {
            None => return truncated_error(ar),
            Some(p) => ph.copy_from_slice(&p[..42]),
        }

        if !self.found_header && ph[0] == b'M' && ph[1] == b'Z' {
            let err = self.cab_skip_sfx(ar);
            if err < ARCHIVE_WARN {
                return err;
            }
            match ar.read_ahead(42).data {
                None => return truncated_error(ar),
                Some(p) => ph.copy_from_slice(&p[..42]),
            }
        }

        self.cab_offset = 0;
        let invalid = |ar: &mut ArchiveRead| -> i32 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid CAB header");
            ARCHIVE_FATAL
        };
        let p = &ph;
        if &p[0..4] != b"MSCF" {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Couldn't find out CAB header");
            return ARCHIVE_FATAL;
        }
        let hd = &mut self.cfheader;
        hd.total_bytes = archive_le32dec(&p[8..]);
        hd.files_offset = archive_le32dec(&p[16..]);
        hd.minor = p[24];
        hd.major = p[25];
        hd.folder_count = archive_le16dec(&p[26..]);
        if hd.folder_count == 0 {
            return invalid(ar);
        }
        hd.file_count = archive_le16dec(&p[28..]);
        if hd.file_count == 0 {
            return invalid(ar);
        }
        hd.flags = archive_le16dec(&p[30..]);
        hd.setid = archive_le16dec(&p[32..]);
        hd.cabinet = archive_le16dec(&p[34..]);
        let mut used: usize = 34 + 2;
        if hd.flags & RESERVE_PRESENT != 0 {
            let cfheader = archive_le16dec(&p[36..]);
            if cfheader > 60000 {
                return invalid(ar);
            }
            hd.cffolder = p[38];
            hd.cfdata = p[39];
            used += 4;
            used += cfheader as usize;
        } else {
            hd.cffolder = 0;
        }
        let flags = hd.flags;
        // Two strings each for PREV_CABINET and NEXT_CABINET.
        let nstr = (if flags & PREV_CABINET != 0 { 2 } else { 0 })
            + (if flags & NEXT_CABINET != 0 { 2 } else { 0 });
        for _ in 0..nstr {
            let len = match ar.read_ahead(used + 256).data {
                None => return truncated_error(ar),
                Some(p) => cab_strnlen(&p[used..], 255),
            };
            if len <= 0 {
                return invalid(ar);
            }
            used += len as usize + 1;
        }
        ar.read_consume(used as i64);
        self.cab_offset += used as i64;
        used = 0;

        // Read CFFOLDER.
        let reserve = self.cfheader.flags & RESERVE_PRESENT != 0;
        let folder_count = self.cfheader.folder_count as usize;
        self.cfheader.folder_array = Vec::new();
        let mut bytes: usize = 8;
        if reserve {
            bytes += self.cfheader.cffolder as usize;
        }
        bytes *= folder_count;
        let cffolder_extra = if reserve {
            self.cfheader.cffolder as usize
        } else {
            0
        };
        let mut offset32: u32 = 0;
        let mut bad = false;
        let mut folders: Vec<CfFolder> = Vec::with_capacity(folder_count);
        match ar.read_ahead(bytes).data {
            None => return truncated_error(ar),
            Some(p) => {
                let mut off = 0usize;
                for _ in 0..folder_count {
                    let mut f = CfFolder {
                        cfdata_offset_in_cab: archive_le32dec(&p[off..]),
                        cfdata_count: archive_le16dec(&p[off + 4..]),
                        comptype: archive_le16dec(&p[off + 6..]) & 0x0F,
                        compdata: archive_le16dec(&p[off + 6..]) >> 8,
                        ..CfFolder::default()
                    };
                    f.compname = if (f.comptype as usize) < COMPRESSION_NAME.len() {
                        COMPRESSION_NAME[f.comptype as usize]
                    } else {
                        "UNKNOWN"
                    };
                    off += 8 + cffolder_extra;
                    used += 8 + cffolder_extra;
                    if offset32 >= f.cfdata_offset_in_cab {
                        bad = true;
                        break;
                    }
                    offset32 = f.cfdata_offset_in_cab;
                    f.decompress_init = false;
                    folders.push(f);
                }
            }
        }
        if bad {
            return invalid(ar);
        }
        self.cfheader.folder_array = folders;
        ar.read_consume(used as i64);
        self.cab_offset += used as i64;

        // Read CFFILE.
        let skip = self.cfheader.files_offset as i64 - self.cab_offset;
        if skip < 0 {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Invalid offset of CFFILE {} < {}",
                    self.cfheader.files_offset as i64, self.cab_offset
                ),
            );
            return ARCHIVE_FATAL;
        }
        if skip != 0 {
            ar.read_consume(skip);
            self.cab_offset += skip;
        }
        let file_count = self.cfheader.file_count as usize;
        self.cfheader.file_array = Vec::with_capacity(file_count);
        let mut prev_folder: i32 = -1;
        let mut cur_folder: i32;
        for i in 0..file_count {
            let mut file = CfFile::default();
            match ar.read_ahead(16).data {
                None => return truncated_error(ar),
                Some(p) => {
                    file.uncompressed_size = archive_le32dec(p);
                    file.offset = archive_le32dec(&p[4..]);
                    file.folder = archive_le16dec(&p[8..]);
                    file.mtime = cab_dos_time(&p[10..]);
                    file.attr = archive_le16dec(&p[14..]) as u8;
                }
            }
            ar.read_consume(16);
            self.cab_offset += 16;

            // cab_read_ahead_remaining(a, 256, &avail)
            let mut min = 256usize;
            let len: isize;
            loop {
                if min == 0 {
                    return truncated_error(ar);
                }
                let a = ar.read_ahead(min);
                if let Some(p) = a.data {
                    len = cab_strnlen(p, p.len() - 1);
                    if len > 0 {
                        file.pathname = p[..len as usize].to_vec();
                    }
                    break;
                }
                min -= 1;
            }
            if len <= 0 {
                return invalid(ar);
            }
            ar.read_consume(len as i64 + 1);
            self.cab_offset += len as i64 + 1;

            if file.uncompressed_size > 0x7FFF_8000 {
                return invalid(ar);
            }
            if file.offset as i64 + file.uncompressed_size as i64 > 0x7FFF_8000i64 {
                return invalid(ar);
            }
            match file.folder {
                I_FOLD_CONTINUED_TO_NEXT => {
                    if i != file_count - 1 {
                        return invalid(ar);
                    }
                    cur_folder = folder_count as i32 - 1;
                }
                I_FOLD_CONTINUED_PREV_AND_NEXT | I_FOLD_CONTINUED_FROM_PREV => {
                    if file.folder == I_FOLD_CONTINUED_PREV_AND_NEXT && file_count != 1 {
                        return invalid(ar);
                    }
                    if i != 0 {
                        return invalid(ar);
                    }
                    cur_folder = 0;
                    prev_folder = 0;
                    offset32 = file.offset;
                }
                _ => {
                    if file.folder as usize >= folder_count {
                        return invalid(ar);
                    }
                    cur_folder = file.folder as i32;
                }
            }
            if cur_folder < prev_folder {
                return invalid(ar);
            }
            if cur_folder != prev_folder {
                offset32 = 0;
            }
            prev_folder = cur_folder;
            if offset32 != file.offset {
                return invalid(ar);
            }
            offset32 = offset32.wrapping_add(file.uncompressed_size);
            if file.uncompressed_size > 0
                && self.cfheader.folder_array[cur_folder as usize].cfdata_count == 0
            {
                return invalid(ar);
            }
            self.cfheader.file_array.push(file);
        }

        if self.cfheader.cabinet != 0 || self.cfheader.flags & (PREV_CABINET | NEXT_CABINET) != 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Multivolume cabinet file is unsupported",
            );
            return ARCHIVE_WARN;
        }
        ARCHIVE_OK
    }

    /// C: cab_checksum_update
    fn cab_checksum_update(&mut self, ar: &mut ArchiveRead, bytes: usize) {
        let cfdata = self.cfd();
        if cfdata.sum == 0 || !cfdata.sum_ptr {
            return;
        }
        let a = ar.read_ahead(bytes);
        let Some(data) = a.data else {
            cfdata.sum_ptr = false;
            return;
        };
        let mut p = 0usize;
        let mut sumbytes = bytes;
        if cfdata.sum_extra_avail != 0 {
            while cfdata.sum_extra_avail < 4 && sumbytes > 0 {
                cfdata.sum_extra[cfdata.sum_extra_avail as usize] = data[p];
                cfdata.sum_extra_avail += 1;
                p += 1;
                sumbytes -= 1;
            }
            if cfdata.sum_extra_avail == 4 {
                cfdata.sum_calculated =
                    cab_checksum_cfdata_4(&cfdata.sum_extra, 4, cfdata.sum_calculated);
                cfdata.sum_extra_avail = 0;
            }
        }
        if sumbytes != 0 {
            let odd = sumbytes & 3;
            if sumbytes - odd > 0 {
                cfdata.sum_calculated =
                    cab_checksum_cfdata_4(&data[p..], sumbytes - odd, cfdata.sum_calculated);
            }
            if odd != 0 {
                let s = p + sumbytes - odd;
                cfdata.sum_extra[..odd].copy_from_slice(&data[s..s + odd]);
            }
            cfdata.sum_extra_avail = odd as i32;
        }
        cfdata.sum_ptr = false;
    }

    /// C: cab_checksum_finish
    fn cab_checksum_finish(&mut self, ar: &mut ArchiveRead) -> i32 {
        let reserve = self.cfheader.flags & RESERVE_PRESENT != 0;
        let cfdata_res = self.cfheader.cfdata as usize;
        let fi = self.fidx();
        let cfdata = &mut self.cfheader.folder_array[fi].cfdata;
        if cfdata.sum == 0 {
            return ARCHIVE_OK;
        }
        if cfdata.sum_extra_avail != 0 {
            cfdata.sum_calculated = cab_checksum_cfdata(
                &cfdata.sum_extra,
                cfdata.sum_extra_avail as usize,
                cfdata.sum_calculated,
            );
            cfdata.sum_extra_avail = 0;
        }
        let mut l = 4usize;
        if reserve {
            l += cfdata_res;
        }
        let img = &cfdata.memimage;
        let slice = if img.len() >= 4 + l {
            &img[4..4 + l]
        } else {
            &[][..]
        };
        if slice.len() == l {
            cfdata.sum_calculated = cab_checksum_cfdata(slice, l, cfdata.sum_calculated);
        }
        if cfdata.sum_calculated != cfdata.sum {
            let msg = format!(
                "Checksum error CFDATA[{}] {:x}:{:x} in {} bytes",
                self.cfheader.folder_array[fi].cfdata_index - 1,
                self.cfheader.folder_array[fi].cfdata.sum,
                self.cfheader.folder_array[fi].cfdata.sum_calculated,
                self.cfheader.folder_array[fi].cfdata.compressed_size
            );
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg);
            return ARCHIVE_FAILED;
        }
        ARCHIVE_OK
    }

    /// C: cab_next_cfdata
    fn cab_next_cfdata(&mut self, ar: &mut ArchiveRead) -> i32 {
        if self.entry_cfdata && self.cfd().uncompressed_bytes_remaining > 0 {
            return ARCHIVE_OK;
        }

        if !self.entry_cfdata {
            self.folder().cfdata_index = 0;
            let skip = self.folder().cfdata_offset_in_cab as i64 - self.cab_offset;
            if skip < 0 {
                let folder_index = match self.entry_file_folder() {
                    I_FOLD_CONTINUED_FROM_PREV | I_FOLD_CONTINUED_PREV_AND_NEXT => 0,
                    I_FOLD_CONTINUED_TO_NEXT => self.cfheader.folder_count as i32 - 1,
                    f => f as i32,
                };
                let off = self.folder().cfdata_offset_in_cab;
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "Invalid offset of CFDATA in folder({}) {} < {}",
                        folder_index, off as i64, self.cab_offset
                    ),
                );
                return ARCHIVE_FATAL;
            }
            if skip > 0 {
                if ar.read_consume(skip) < 0 {
                    return ARCHIVE_FATAL;
                }
                self.cab_offset = self.folder().cfdata_offset_in_cab as i64;
            }
        }

        let invalid = |ar: &mut ArchiveRead| -> i32 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid CFDATA");
            ARCHIVE_FATAL
        };
        if self.folder().cfdata_index < self.folder().cfdata_count as i32 {
            self.folder().cfdata_index += 1;
            self.entry_cfdata = true;
            {
                let cfdata = self.cfd();
                cfdata.sum_calculated = 0;
                cfdata.sum_extra_avail = 0;
                cfdata.sum_ptr = false;
            }
            let mut l = 8usize;
            let reserve = self.cfheader.flags & RESERVE_PRESENT != 0;
            if reserve {
                l += self.cfheader.cfdata as usize;
            }
            let (sum, csize, usize_, image) = match ar.read_ahead(l).data {
                None => return truncated_error(ar),
                Some(p) => (
                    archive_le32dec(p),
                    archive_le16dec(&p[4..]),
                    archive_le16dec(&p[6..]),
                    p[..l].to_vec(),
                ),
            };
            let comptype = self.folder().comptype;
            let more = self.folder().cfdata_index < self.folder().cfdata_count as i32;
            let entry_folder = self.entry_file_folder();
            {
                let cfdata = self.cfd();
                cfdata.sum = sum;
                cfdata.compressed_size = csize;
                cfdata.compressed_bytes_remaining = csize;
                cfdata.uncompressed_size = usize_;
                cfdata.uncompressed_bytes_remaining = usize_;
                cfdata.uncompressed_avail = 0;
                cfdata.read_offset = 0;
                cfdata.unconsumed = 0;
            }
            if csize == 0 || csize as u32 > (0x8000 + 6144) {
                return invalid(ar);
            }
            if usize_ > 0x8000 {
                return invalid(ar);
            }
            if usize_ == 0 {
                match entry_folder {
                    I_FOLD_CONTINUED_PREV_AND_NEXT | I_FOLD_CONTINUED_TO_NEXT => {}
                    _ => return invalid(ar),
                }
            }
            if more && usize_ != 0x8000 {
                return invalid(ar);
            }
            if comptype == COMPTYPE_NONE && csize != usize_ {
                return invalid(ar);
            }
            self.cfd().memimage = image;
            ar.read_consume(l as i64);
            self.cab_offset += l as i64;
        } else if self.folder().cfdata_count > 0 {
            let cfdata = self.cfd();
            cfdata.compressed_size = 0;
            cfdata.uncompressed_size = 0;
            cfdata.compressed_bytes_remaining = 0;
            cfdata.uncompressed_bytes_remaining = 0;
        } else {
            self.entry_cfdata = true;
            *self.cfd() = CfData::default();
        }
        ARCHIVE_OK
    }

    /// C: cab_read_ahead_cfdata
    fn cab_read_ahead_cfdata(&mut self, ar: &mut ArchiveRead) -> (Ptr, isize) {
        let err = self.cab_next_cfdata(ar);
        if err < ARCHIVE_OK {
            return (Ptr::Null, err as isize);
        }
        match self.folder().comptype {
            COMPTYPE_NONE => self.cab_read_ahead_cfdata_none(ar),
            COMPTYPE_MSZIP => self.cab_read_ahead_cfdata_deflate(ar),
            COMPTYPE_LZX => self.cab_read_ahead_cfdata_lzx(ar),
            _ => {
                let name = self.folder().compname;
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Unsupported CAB compression : {}", name),
                );
                (Ptr::Null, ARCHIVE_FAILED as isize)
            }
        }
    }

    /// C: cab_read_ahead_cfdata_none
    fn cab_read_ahead_cfdata_none(&mut self, ar: &mut ArchiveRead) -> (Ptr, isize) {
        let mut avail = ar.read_ahead(1).avail;
        if avail <= 0 {
            return (Ptr::Null, truncated_error(ar) as isize);
        }
        let cfdata = self.cfd();
        if avail > cfdata.uncompressed_bytes_remaining as isize {
            avail = cfdata.uncompressed_bytes_remaining as isize;
        }
        cfdata.uncompressed_avail = cfdata.uncompressed_size;
        cfdata.unconsumed = avail as i64;
        cfdata.sum_ptr = true;
        (Ptr::Stream, avail)
    }

    fn ensure_uncompressed_buffer(&mut self) {
        if self.uncompressed_buffer.is_empty() {
            self.uncompressed_buffer = vec![0u8; 0x8000];
        }
    }

    /// C: cab_read_ahead_cfdata_deflate
    fn cab_read_ahead_cfdata_deflate(&mut self, ar: &mut ArchiveRead) -> (Ptr, isize) {
        self.ensure_uncompressed_buffer();
        let (mut uavail, usize_, read_offset) = {
            let c = self.cfd();
            (c.uncompressed_avail, c.uncompressed_size, c.read_offset)
        };
        if uavail == usize_ {
            return (
                Ptr::Buf(read_offset as usize),
                (uavail as i32 - read_offset as i32) as isize,
            );
        }

        if !self.folder().decompress_init {
            let r = match self.stream.as_mut() {
                Some(s) => s.reset(),
                None => match Inflater::new(-15) {
                    Ok(s) => {
                        self.stream = Some(s);
                        Z_OK
                    }
                    Err(e) => e,
                },
            };
            if r != Z_OK {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Can't initialize deflate decompression.",
                );
                return (Ptr::Null, ARCHIVE_FATAL as isize);
            }
            self.folder().decompress_init = true;
        }

        let mut mszip: i32 = if self.cfd().compressed_bytes_remaining == self.cfd().compressed_size
        {
            2
        } else {
            0
        };
        let mut eod = false;
        let mut total_out: usize = uavail as usize;

        enum Step {
            NoMszip,
            SigOnly(usize),
            Zlib(i32),
            Done(usize, bool),
        }

        while !eod && total_out < usize_ as usize {
            let a = ar.read_ahead(1);
            let mut bytes_avail = a.avail;
            if bytes_avail <= 0 {
                return (Ptr::Null, truncated_error(ar) as isize);
            }
            let cbr = self.cfd().compressed_bytes_remaining as isize;
            if bytes_avail > cbr {
                bytes_avail = cbr;
            }
            let step = {
                let d = a.data.unwrap_or(&[]);
                let ba = bytes_avail as usize;
                let input = &d[..ba.min(d.len())];
                let mut skip_sig = 0usize;
                let mut early: Option<Step> = None;
                if mszip > 0 {
                    if bytes_avail <= 0 {
                        early = Some(Step::NoMszip);
                    } else if bytes_avail <= mszip as isize {
                        if mszip == 2 {
                            if input[0] != 0x43 || (bytes_avail > 1 && input[1] != 0x4b) {
                                early = Some(Step::NoMszip);
                            }
                        } else if input[0] != 0x4b {
                            early = Some(Step::NoMszip);
                        }
                        if early.is_none() {
                            early = Some(Step::SigOnly(ba));
                        }
                    } else {
                        if (mszip == 1 && input[0] != 0x4b)
                            || (mszip == 2 && (input[0] != 0x43 || input[1] != 0x4b))
                        {
                            early = Some(Step::NoMszip);
                        } else {
                            skip_sig = mszip as usize;
                        }
                    }
                }
                match early {
                    Some(s) => s,
                    None => {
                        let stream = self.stream.as_mut().expect("inflate stream");
                        let out = &mut self.uncompressed_buffer[total_out..usize_ as usize];
                        let (r, consumed, produced) = stream.inflate(&input[skip_sig..], out, 0);
                        match r {
                            Z_OK | Z_STREAM_END => {
                                total_out += produced;
                                Step::Done(skip_sig + consumed, r == Z_STREAM_END)
                            }
                            _ => Step::Zlib(r),
                        }
                    }
                }
            };
            match step {
                Step::NoMszip => {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "CFDATA incorrect(no MSZIP signature)");
                    return (Ptr::Null, ARCHIVE_FATAL as isize);
                }
                Step::SigOnly(n) => {
                    {
                        let c = self.cfd();
                        c.unconsumed = n as i64;
                        c.sum_ptr = true;
                    }
                    if self.cab_minimum_consume_cfdata(ar, n as i64) < 0 {
                        return (Ptr::Null, ARCHIVE_FATAL as isize);
                    }
                    mszip -= n as i32;
                    continue;
                }
                Step::Zlib(r) => return self.zlib_failed(ar, r),
                Step::Done(total_in, e) => {
                    mszip = 0;
                    eod = e;
                    let c = self.cfd();
                    c.unconsumed = total_in as i64;
                    c.sum_ptr = true;
                    if self.cab_minimum_consume_cfdata(ar, total_in as i64) < 0 {
                        return (Ptr::Null, ARCHIVE_FATAL as isize);
                    }
                }
            }
        }
        uavail = total_out as u16;

        if (uavail as i32) < usize_ as i32 {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                format!("Invalid uncompressed size ({} < {})", uavail, usize_),
            );
            return (Ptr::Null, ARCHIVE_FATAL as isize);
        }

        let cbr = self.cfd().compressed_bytes_remaining;
        if cbr > 0 {
            let a = ar.read_ahead(cbr as usize);
            let has = a.data.is_some();
            if a.avail <= 0 {
                return (Ptr::Null, truncated_error(ar) as isize);
            }
            let c = self.cfd();
            c.unconsumed = cbr as i64;
            c.sum_ptr = has;
            if self.cab_minimum_consume_cfdata(ar, cbr as i64) < 0 {
                return (Ptr::Null, ARCHIVE_FATAL as isize);
            }
        }

        if self.folder().cfdata_index < self.folder().cfdata_count as i32 {
            let stream = self.stream.as_mut().expect("inflate stream");
            let r = stream.reset();
            if r != Z_OK {
                return self.zlib_failed(ar, r);
            }
            let stream = self.stream.as_mut().expect("inflate stream");
            let r = stream.set_dictionary(&self.uncompressed_buffer[..usize_ as usize]);
            if r != Z_OK {
                return self.zlib_failed(ar, r);
            }
        }

        let c = self.cfd();
        let read_offset = c.read_offset;
        c.uncompressed_avail = uavail;
        (
            Ptr::Buf(read_offset as usize),
            (uavail as i32 - read_offset as i32) as isize,
        )
    }

    fn zlib_failed(&mut self, ar: &mut ArchiveRead, r: i32) -> (Ptr, isize) {
        if r == rs_zlib::Z_MEM_ERROR {
            ar.set_error(libc_enomem(), "Out of memory for deflate decompression");
        } else {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                format!("Deflate decompression failed ({})", r),
            );
        }
        (Ptr::Null, ARCHIVE_FATAL as isize)
    }

    /// C: cab_read_ahead_cfdata_lzx
    fn cab_read_ahead_cfdata_lzx(&mut self, ar: &mut ArchiveRead) -> (Ptr, isize) {
        self.ensure_uncompressed_buffer();
        let (mut uavail, usize_, read_offset) = {
            let c = self.cfd();
            (c.uncompressed_avail, c.uncompressed_size, c.read_offset)
        };
        if uavail == usize_ {
            return (
                Ptr::Buf(read_offset as usize),
                (uavail as i32 - read_offset as i32) as isize,
            );
        }

        if !self.folder().decompress_init {
            let compdata = self.folder().compdata as i32;
            let r = self.xstrm.decode_init(compdata);
            if r != ARCHIVE_OK {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Can't initialize LZX decompression.");
                return (Ptr::Null, ARCHIVE_FATAL as isize);
            }
            self.folder().decompress_init = true;
        }

        self.xstrm.cleanup_bitstream();
        self.xstrm.total_out = uavail as i64;
        while self.xstrm.total_out < usize_ as i64 {
            let a = ar.read_ahead(1);
            let mut bytes_avail = a.avail;
            let Some(d) = a.data else {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated CAB file data");
                return (Ptr::Null, ARCHIVE_FATAL as isize);
            };
            let cbr = self.cfheader.folder_array[self.entry_cffolder.unwrap_or(0)]
                .cfdata
                .compressed_bytes_remaining as isize;
            if bytes_avail > cbr {
                bytes_avail = cbr;
            }
            let ba = bytes_avail as usize;
            let last = cbr == bytes_avail;
            let total_out = self.xstrm.total_out as usize;
            let (r, total_in) = {
                let mut io = Io {
                    inp: &d[..ba],
                    in_pos: 0,
                    out: &mut self.uncompressed_buffer[total_out..usize_ as usize],
                    out_pos: 0,
                };
                self.xstrm.total_in = 0;
                let r = self.xstrm.decode(&mut io, last);
                (r, self.xstrm.total_in)
            };
            match r {
                ARCHIVE_OK | ARCHIVE_EOF => {}
                _ => {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!("LZX decompression failed ({})", r),
                    );
                    return (Ptr::Null, ARCHIVE_FATAL as isize);
                }
            }
            {
                let c = self.cfd();
                c.unconsumed = total_in;
                c.sum_ptr = true;
            }
            if self.cab_minimum_consume_cfdata(ar, total_in) < 0 {
                return (Ptr::Null, ARCHIVE_FATAL as isize);
            }
        }

        uavail = self.xstrm.total_out as u16;
        let cbr = self.cfd().compressed_bytes_remaining;
        if cbr > 0 {
            let a = ar.read_ahead(cbr as usize);
            let has = a.data.is_some();
            if a.avail <= 0 {
                return (Ptr::Null, truncated_error(ar) as isize);
            }
            let c = self.cfd();
            c.unconsumed = cbr as i64;
            c.sum_ptr = has;
            if self.cab_minimum_consume_cfdata(ar, cbr as i64) < 0 {
                return (Ptr::Null, ARCHIVE_FATAL as isize);
            }
        }

        let offset = (self.folder().cfdata_index.wrapping_sub(1)).wrapping_mul(0x8000) as u32;
        self.xstrm
            .translation(&mut self.uncompressed_buffer, usize_ as usize, offset);

        let c = self.cfd();
        let read_offset = c.read_offset;
        c.uncompressed_avail = uavail;
        (
            Ptr::Buf(read_offset as usize),
            (uavail as i32 - read_offset as i32) as isize,
        )
    }

    /// C: cab_consume_cfdata
    fn cab_consume_cfdata(&mut self, ar: &mut ArchiveRead, consumed_bytes: i64) -> i64 {
        let mut rbytes = self.cab_minimum_consume_cfdata(ar, consumed_bytes);
        if rbytes < 0 {
            return ARCHIVE_FATAL as i64;
        }
        while rbytes > 0 {
            if self.cfd().compressed_size == 0 {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid CFDATA");
                return ARCHIVE_FATAL as i64;
            }
            let mut cbytes = self.cfd().uncompressed_bytes_remaining as i64;
            if cbytes > rbytes {
                cbytes = rbytes;
            }
            rbytes -= cbytes;

            let ef = self.entry_file_folder();
            if self.cfd().uncompressed_avail == 0
                && (ef == I_FOLD_CONTINUED_PREV_AND_NEXT || ef == I_FOLD_CONTINUED_FROM_PREV)
            {
                if cbytes == self.cfd().uncompressed_bytes_remaining as i64 {
                    let cs = self.cfd().compressed_size;
                    ar.read_consume(cs as i64);
                    self.cab_offset += cs as i64;
                    {
                        let c = self.cfd();
                        c.compressed_bytes_remaining = 0;
                        c.uncompressed_bytes_remaining = 0;
                    }
                    let err = self.cab_next_cfdata(ar);
                    if err < 0 {
                        return err as i64;
                    }
                    if self.cfd().uncompressed_size == 0 {
                        match ef {
                            I_FOLD_CONTINUED_PREV_AND_NEXT
                            | I_FOLD_CONTINUED_TO_NEXT
                            | I_FOLD_CONTINUED_FROM_PREV => rbytes = 0,
                            _ => {}
                        }
                    }
                    continue;
                }
                let c = self.cfd();
                c.read_offset = c.read_offset.wrapping_add(cbytes as u16);
                c.uncompressed_bytes_remaining =
                    c.uncompressed_bytes_remaining.wrapping_sub(cbytes as u16);
                break;
            } else if cbytes == 0 {
                let err = self.cab_next_cfdata(ar);
                if err < 0 {
                    return err as i64;
                }
                if self.cfd().uncompressed_size == 0 {
                    match ef {
                        I_FOLD_CONTINUED_PREV_AND_NEXT
                        | I_FOLD_CONTINUED_TO_NEXT
                        | I_FOLD_CONTINUED_FROM_PREV => return ARCHIVE_FATAL as i64,
                        _ => {}
                    }
                }
                continue;
            }
            while cbytes > 0 {
                let (_, mut avail) = self.cab_read_ahead_cfdata(ar);
                if avail <= 0 {
                    return ARCHIVE_FATAL as i64;
                }
                if avail as i64 > cbytes {
                    avail = cbytes as isize;
                }
                if self.cab_minimum_consume_cfdata(ar, avail as i64) < 0 {
                    return ARCHIVE_FATAL as i64;
                }
                cbytes -= avail as i64;
            }
        }
        consumed_bytes
    }

    /// C: cab_minimum_consume_cfdata
    fn cab_minimum_consume_cfdata(&mut self, ar: &mut ArchiveRead, consumed_bytes: i64) -> i64 {
        let comptype = self.folder().comptype;
        let mut rbytes = consumed_bytes;
        let cbytes: i64;
        {
            let cfdata = self.cfd();
            if comptype == COMPTYPE_NONE {
                cbytes = if consumed_bytes < cfdata.unconsumed {
                    consumed_bytes
                } else {
                    cfdata.unconsumed
                };
                rbytes -= cbytes;
                cfdata.read_offset = cfdata.read_offset.wrapping_add(cbytes as u16);
                cfdata.uncompressed_bytes_remaining = cfdata
                    .uncompressed_bytes_remaining
                    .wrapping_sub(cbytes as u16);
                cfdata.unconsumed -= cbytes;
            } else {
                let mut cb = cfdata.uncompressed_avail as i64 - cfdata.read_offset as i64;
                if cb > 0 {
                    if consumed_bytes < cb {
                        cb = consumed_bytes;
                    }
                    rbytes -= cb;
                    cfdata.read_offset = cfdata.read_offset.wrapping_add(cb as u16);
                    cfdata.uncompressed_bytes_remaining =
                        cfdata.uncompressed_bytes_remaining.wrapping_sub(cb as u16);
                }
                if cfdata.unconsumed != 0 {
                    cb = cfdata.unconsumed;
                    cfdata.unconsumed = 0;
                } else {
                    cb = 0;
                }
                cbytes = cb;
            }
        }
        if cbytes != 0 {
            self.cab_checksum_update(ar, cbytes as usize);
            ar.read_consume(cbytes);
            self.cab_offset += cbytes;
            let remaining = {
                let c = self.cfd();
                c.compressed_bytes_remaining =
                    c.compressed_bytes_remaining.wrapping_sub(cbytes as u16);
                c.compressed_bytes_remaining
            };
            if remaining == 0 {
                let err = self.cab_checksum_finish(ar);
                if err < 0 {
                    return err as i64;
                }
            }
        }
        rbytes
    }

    /// C: cab_read_data
    fn cab_read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> i32 {
        if self.entry_bytes_remaining == 0 {
            block.offset = self.entry_offset;
            self.end_of_entry = true;
            return ARCHIVE_OK;
        }

        let (ptr, mut bytes_avail) = self.cab_read_ahead_cfdata(ar);
        if bytes_avail <= 0 {
            block.offset = 0;
            if bytes_avail == 0 && self.entry_cfdata && self.cfd().uncompressed_size == 0 {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid CFDATA");
                return ARCHIVE_FATAL;
            }
            return bytes_avail as i32;
        }
        if bytes_avail as i64 > self.entry_bytes_remaining {
            bytes_avail = self.entry_bytes_remaining as isize;
        }
        let n = bytes_avail as usize;
        match ptr {
            Ptr::Stream => {
                if let Some(d) = ar.read_ahead(n).data {
                    block.data.extend_from_slice(&d[..n]);
                }
            }
            Ptr::Buf(off) => {
                block
                    .data
                    .extend_from_slice(&self.uncompressed_buffer[off..off + n]);
            }
            Ptr::Null => {}
        }
        block.offset = self.entry_offset;
        self.entry_offset += bytes_avail as i64;
        self.entry_bytes_remaining -= bytes_avail as i64;
        if self.entry_bytes_remaining == 0 {
            self.end_of_entry = true;
        }
        self.entry_unconsumed = bytes_avail as i64;
        if self.folder().comptype == COMPTYPE_NONE {
            let eu = self.entry_unconsumed;
            let c = self.cfd();
            if c.unconsumed > eu {
                c.unconsumed = eu;
            }
        }
        ARCHIVE_OK
    }
}

fn libc_enomem() -> i32 {
    12
}

impl FormatReader for Cab {
    /// C: archive_read_format_cab_bid
    fn bid(&mut self, ar: &mut ArchiveRead, best_bid: i32) -> i32 {
        if best_bid > 64 {
            return -1;
        }
        let (head0, head1, is_sig) = match ar.read_ahead(8).data {
            None => return -1,
            Some(p) => (p[0], p[1], &p[..8] == b"MSCF\0\0\0\0"),
        };
        if is_sig {
            return 64;
        }
        if head0 == b'M' && head1 == b'Z' {
            let mut offset: usize = 0;
            let mut window: usize = 4096;
            while offset < 1024 * 128 {
                match ar.read_ahead(offset + window).data {
                    None => {
                        window >>= 1;
                        if window < 128 {
                            return 0;
                        }
                        continue;
                    }
                    Some(h) => {
                        let bytes_avail = h.len();
                        let mut p = offset;
                        while p + 8 < bytes_avail {
                            let next = find_cab_magic(&h[p..]);
                            if next == 0 {
                                return 64;
                            }
                            p += next;
                        }
                        offset = p;
                    }
                }
            }
        }
        0
    }

    /// C: archive_read_format_cab_options
    fn options(&mut self, ar: &mut ArchiveRead, key: &str, value: Option<&str>) -> Option<Status> {
        if key == "hdrcharset" {
            let mut ret = Status::Failed;
            match value {
                None | Some("") => ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "cab: hdrcharset option needs a character-set name",
                ),
                Some(v) => match StringConv::from_charset(v, false) {
                    Ok(sc) => {
                        self.sconv = Some(sc);
                        ret = Status::Ok;
                    }
                    Err(e) => {
                        self.sconv = None;
                        ar.set_error(e.errno, e.message);
                        ret = Status::Fatal;
                    }
                },
            }
            return Some(ret);
        }
        Some(Status::Warn)
    }

    /// C: archive_read_format_cab_read_header
    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        let mut err = ARCHIVE_OK;
        if !self.found_header {
            err = self.cab_read_header(ar);
            if err < ARCHIVE_WARN {
                return Status::from_code(err);
            }
            self.found_header = true;
        }

        if self.cfheader.file_index >= self.cfheader.file_count as usize {
            self.end_of_archive = true;
            return Status::Eof;
        }
        let file_idx = self.cfheader.file_index;
        self.cfheader.file_index += 1;

        self.end_of_entry = false;
        self.end_of_entry_cleanup = false;
        self.entry_unconsumed = 0;
        self.entry_cffile = file_idx;

        let (ffolder, fattr, fsize, fmtime) = {
            let f = &self.cfheader.file_array[file_idx];
            (f.folder, f.attr, f.uncompressed_size, f.mtime)
        };

        let prev_folder = self.entry_cffolder;
        let hd = &self.cfheader;
        let new_folder = match ffolder {
            I_FOLD_CONTINUED_FROM_PREV | I_FOLD_CONTINUED_PREV_AND_NEXT => 0,
            I_FOLD_CONTINUED_TO_NEXT => hd.folder_count as usize - 1,
            f => f as usize,
        };
        self.entry_cffolder = Some(new_folder);
        if prev_folder != self.entry_cffolder {
            self.entry_cfdata = false;
        }

        let use_utf8 = fattr & ATTR_NAME_IS_UTF != 0;
        if use_utf8 && self.sconv_utf8.is_none() {
            match StringConv::from_charset("UTF-8", true) {
                Ok(sc) => self.sconv_utf8 = Some(sc),
                Err(e) => {
                    ar.set_error(e.errno, e.message);
                    return Status::Fatal;
                }
            }
        }
        // The default conversion is NULL outside Windows.
        let sconv: Option<&StringConv> = if use_utf8 {
            self.sconv_utf8.as_ref()
        } else {
            self.sconv.as_ref()
        };

        let r =
            cab_convert_path_separator_1(&mut self.cfheader.file_array[file_idx].pathname, fattr);
        let pathname = self.cfheader.file_array[file_idx].pathname.clone();
        if entry.copy_pathname_l(Some(&pathname), sconv) != 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Pathname cannot be converted from {} to current locale.",
                    sconv.map_or("", |s| s.charset_name())
                ),
            );
            err = ARCHIVE_WARN;
        }
        if r < 0 {
            cab_convert_path_separator_2(entry);
        }

        entry.set_size(fsize as i64);
        if fattr & ATTR_RDONLY != 0 {
            entry.set_mode(AE_IFREG | 0o555);
        } else {
            entry.set_mode(AE_IFREG | 0o666);
        }
        entry.set_mtime(fmtime, 0);

        self.entry_bytes_remaining = fsize as i64;
        self.entry_offset = 0;
        if fsize == 0 {
            self.end_of_entry_cleanup = true;
            self.end_of_entry = true;
        }

        let compname = self.cfheader.folder_array[new_folder].compname;
        ar.archive.archive_format_name = Some(Cow::Owned(format!(
            "CAB {}.{} ({})",
            self.cfheader.major, self.cfheader.minor, compname
        )));

        Status::from_code(err)
    }

    /// C: archive_read_format_cab_read_data
    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        match self.entry_file_folder() {
            I_FOLD_CONTINUED_FROM_PREV
            | I_FOLD_CONTINUED_TO_NEXT
            | I_FOLD_CONTINUED_PREV_AND_NEXT => {
                block.offset = 0;
                ar.clear_error();
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Cannot restore this file split in multivolume.",
                );
                return Status::Failed;
            }
            _ => {}
        }
        if !self.read_data_invoked {
            if self.bytes_skipped != 0 {
                if !self.entry_cfdata {
                    let r = self.cab_next_cfdata(ar);
                    if r < 0 {
                        return Status::from_code(r);
                    }
                }
                let bs = self.bytes_skipped;
                if self.cab_consume_cfdata(ar, bs) < 0 {
                    return Status::Fatal;
                }
                self.bytes_skipped = 0;
            }
            self.read_data_invoked = true;
        }
        if self.entry_unconsumed != 0 {
            let eu = self.entry_unconsumed;
            let r = self.cab_consume_cfdata(ar, eu) as i32;
            self.entry_unconsumed = 0;
            if r < 0 {
                return Status::from_code(r);
            }
        }
        if self.end_of_archive || self.end_of_entry {
            if !self.end_of_entry_cleanup {
                self.end_of_entry_cleanup = true;
            }
            block.offset = self.entry_offset;
            return Status::Eof;
        }
        Status::from_code(self.cab_read_data(ar, block))
    }

    /// C: archive_read_format_cab_read_data_skip
    fn read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        if self.end_of_archive {
            return Status::Eof;
        }
        if !self.read_data_invoked {
            self.bytes_skipped += self.entry_bytes_remaining;
            self.entry_bytes_remaining = 0;
            self.end_of_entry_cleanup = true;
            self.end_of_entry = true;
            return Status::Ok;
        }

        if self.entry_unconsumed != 0 {
            let eu = self.entry_unconsumed;
            let r = self.cab_consume_cfdata(ar, eu) as i32;
            self.entry_unconsumed = 0;
            if r < 0 {
                return Status::from_code(r);
            }
        } else if !self.entry_cfdata {
            let r = self.cab_next_cfdata(ar);
            if r < 0 {
                return Status::from_code(r);
            }
        }

        if self.end_of_entry_cleanup {
            return Status::Ok;
        }

        let ebr = self.entry_bytes_remaining;
        let bytes_skipped = self.cab_consume_cfdata(ar, ebr);
        if bytes_skipped < 0 {
            return Status::Fatal;
        }

        if self.folder().comptype == COMPTYPE_NONE && self.entry_cfdata {
            self.cfd().unconsumed = 0;
        }

        self.end_of_entry_cleanup = true;
        self.end_of_entry = true;
        Status::Ok
    }

    /// C: archive_read_format_cab_cleanup
    fn cleanup(&mut self, _ar: &mut ArchiveRead) -> Status {
        Status::Ok
    }
}
