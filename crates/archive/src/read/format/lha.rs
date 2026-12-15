//! LHA / LZH reader (lh0, lh5, lh6, lh7, lhd, lz4 stored; header levels 0-3, self-extracting
//! prefixes). As in the C, lh1-lh4, lzs and lz5 are recognised but their data is reported as
//! unsupported (`ARCHIVE_WARN`).
//!
//! C: libarchive/archive_read_support_format_lha.c

use std::borrow::Cow;
use std::sync::Arc;

use crate::endian::*;
use crate::entry::{Entry, AE_IFDIR, AE_IFLNK, AE_IFMT, AE_IFREG};
use crate::error::*;
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::string::sconv::{SconvCache, StringConv};
use crate::string::{ArchiveMString, ArchiveString};
use crate::time::{dos_to_unix, ntfs_to_unix};
use crate::util::*;

const MAXMATCH: usize = 256; // Maximum match length.
const MINMATCH: usize = 3; // Minimum match length.
/// Literal table size.
const LT_BITLEN_SIZE: usize = 255 + 1 + MAXMATCH - MINMATCH + 1;
/// Position table size (also the pre-literal table).
const PT_BITLEN_SIZE: usize = 3 + 16;

const HTBL_BITS: i32 = 10;

// LHA header common member offsets.
const H_METHOD_OFFSET: usize = 2; // Compress type.
const H_ATTR_OFFSET: usize = 19; // DOS attribute.
const H_LEVEL_OFFSET: usize = 20; // Header level.
const H_SIZE: usize = 22; // Minimum header size.

const BIRTHTIME_IS_SET: i32 = 1;
const ATIME_IS_SET: i32 = 2;
const UNIX_MODE_IS_SET: i32 = 4;
const CRC_IS_SET: i32 = 8;

// ---------------------------------------------------------------------------------------------
// LZHUF decoder state
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Huffman {
    len_size: i32,
    len_avail: i32,
    len_bits: i32,
    freq: [i32; 17],
    bitlen: Vec<u8>,
    max_bits: i32,
    shift_bits: i32,
    tbl_bits: i32,
    tree_used: i32,
    tree_avail: i32,
    /// Direct access table.
    tbl: Vec<u16>,
    /// Binary tree table for extra bits over the direct access: (left, right).
    tree: Vec<(u16, u16)>,
}

#[derive(Default)]
struct Br {
    cache_buffer: u64,
    cache_avail: i32,
}

/// `next_in` / `avail_in` of `struct lzh_stream`, over a borrowed input block.
struct Input<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Input<'_> {
    fn avail_in(&self) -> i32 {
        (self.data.len() - self.pos) as i32
    }
}

const ST_RD_BLOCK: i32 = 0;
const ST_RD_PT_1: i32 = 1;
const ST_RD_PT_2: i32 = 2;
const ST_RD_PT_3: i32 = 3;
const ST_RD_PT_4: i32 = 4;
const ST_RD_LITERAL_1: i32 = 5;
const ST_RD_LITERAL_2: i32 = 6;
const ST_RD_LITERAL_3: i32 = 7;
const ST_RD_POS_DATA_1: i32 = 8;
const ST_GET_LITERAL: i32 = 9;
const ST_GET_POS_1: i32 = 10;
const ST_GET_POS_2: i32 = 11;
const ST_COPY_DATA: i32 = 12;

const W_SIZE: usize = 1 << 17;

/// `struct lzh_dec` (+ the output side of `struct lzh_stream`).
struct LzhDec {
    state: i32,
    w_size: usize,
    w_mask: i32,
    w_buff: Vec<u8>,
    w_pos: i32,
    copy_pos: i32,
    copy_len: i32,
    br: Br,
    lt: Huffman,
    pt: Huffman,
    blocks_avail: i32,
    pos_pt_len_size: i32,
    pos_pt_len_bits: i32,
    literal_pt_len_size: i32,
    literal_pt_len_bits: i32,
    reading_position: i32,
    loop_: i32,
    error: i32,
    /// `strm->avail_out`; the output is `w_buff[..avail_out]` (`ref_ptr`).
    avail_out: i32,
    total_out: i64,
}

const CACHE_MASKS: [u16; 20] = [
    0x0000, 0x0001, 0x0003, 0x0007, 0x000F, 0x001F, 0x003F, 0x007F, 0x00FF, 0x01FF, 0x03FF, 0x07FF,
    0x0FFF, 0x1FFF, 0x3FFF, 0x7FFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF,
];

const fn make_bitlen_tbl() -> [u8; 0x400] {
    let runs: [(u8, usize); 11] = [
        (7, 512),
        (8, 256),
        (9, 128),
        (10, 64),
        (11, 32),
        (12, 16),
        (13, 8),
        (14, 4),
        (15, 2),
        (16, 1),
        (0, 1),
    ];
    let mut t = [0u8; 0x400];
    let mut i = 0;
    let mut r = 0;
    while r < runs.len() {
        let mut k = 0;
        while k < runs[r].1 {
            t[i] = runs[r].0;
            i += 1;
            k += 1;
        }
        r += 1;
    }
    t
}
static BITLEN_TBL: [u8; 0x400] = make_bitlen_tbl();

impl Br {
    #[inline]
    fn has(&self, n: i32) -> bool {
        self.cache_avail >= n
    }

    /// `lzh_br_bits`.
    #[inline]
    fn bits(&self, n: i32) -> i32 {
        let sh = self.cache_avail - n;
        let v = if (0..64).contains(&sh) {
            self.cache_buffer >> sh
        } else {
            0
        };
        ((v as u16) & CACHE_MASKS[n as usize]) as i32
    }

    /// `lzh_br_bits_forced`.
    #[inline]
    fn bits_forced(&self, n: i32) -> i32 {
        let sh = n - self.cache_avail;
        let v = if (0..64).contains(&sh) {
            self.cache_buffer << sh
        } else {
            0
        };
        ((v as u16) & CACHE_MASKS[n as usize]) as i32
    }

    #[inline]
    fn consume(&mut self, n: i32) {
        self.cache_avail -= n;
    }

    /// `lzh_br_fillup`: returns true if the cache buffer is full.
    fn fillup(&mut self, inp: &mut Input<'_>) -> bool {
        let mut n = 64 - self.cache_avail;
        loop {
            let x = n >> 3;
            if inp.avail_in() >= x {
                let p = &inp.data[inp.pos..];
                match x {
                    8 => {
                        self.cache_buffer =
                            u64::from_be_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]]);
                        inp.pos += 8;
                        self.cache_avail += 8 * 8;
                        return true;
                    }
                    7 => {
                        self.cache_buffer = (self.cache_buffer << 56)
                            | u64::from_be_bytes([0, p[0], p[1], p[2], p[3], p[4], p[5], p[6]]);
                        inp.pos += 7;
                        self.cache_avail += 7 * 8;
                        return true;
                    }
                    6 => {
                        self.cache_buffer = (self.cache_buffer << 48)
                            | u64::from_be_bytes([0, 0, p[0], p[1], p[2], p[3], p[4], p[5]]);
                        inp.pos += 6;
                        self.cache_avail += 6 * 8;
                        return true;
                    }
                    0 => return true,
                    _ => {}
                }
            }
            if inp.avail_in() == 0 {
                return false;
            }
            self.cache_buffer = (self.cache_buffer << 8) | u64::from(inp.data[inp.pos]);
            inp.pos += 1;
            self.cache_avail += 8;
            n -= 8;
        }
    }

    /// `lzh_br_read_ahead_0`.
    #[inline]
    fn read_ahead_0(&mut self, inp: &mut Input<'_>, n: i32) -> bool {
        self.has(n) || self.fillup(inp)
    }

    /// `lzh_br_read_ahead`.
    #[inline]
    fn read_ahead(&mut self, inp: &mut Input<'_>, n: i32) -> bool {
        self.read_ahead_0(inp, n) || self.has(n)
    }
}

impl Huffman {
    /// `lzh_huffman_init`.
    fn init(&mut self, len_size: usize, tbl_bits: i32) {
        if self.bitlen.is_empty() {
            self.bitlen = vec![0u8; len_size];
        }
        if self.tbl.is_empty() {
            let bits = tbl_bits.min(HTBL_BITS);
            self.tbl = vec![0u16; 1usize << bits];
        }
        if self.tree.is_empty() && tbl_bits > HTBL_BITS {
            self.tree_avail = 1 << (tbl_bits - HTBL_BITS + 4);
            self.tree = vec![(0u16, 0u16); self.tree_avail as usize];
        }
        self.len_size = len_size as i32;
        self.tbl_bits = tbl_bits;
    }

    /// `lzh_make_fake_table`.
    fn make_fake_table(&mut self, c: u16) -> bool {
        if i32::from(c) >= self.len_size {
            return false;
        }
        self.tbl[0] = c;
        self.max_bits = 0;
        self.shift_bits = 0;
        self.bitlen[c as usize] = 0;
        true
    }

    /// `lzh_make_huffman_table`.
    fn make_huffman_table(&mut self) -> bool {
        let mut bitptn = [0i32; 17];
        let mut weight = [0i32; 17];
        let mut maxbits = 0i32;

        // Initialize bit patterns.
        let mut ptn = 0i32;
        let mut w = 1i32 << 15;
        for i in 1..=16usize {
            bitptn[i] = ptn;
            weight[i] = w;
            if self.freq[i] != 0 {
                ptn = ptn.wrapping_add(self.freq[i].wrapping_mul(w));
                maxbits = i as i32;
            }
            w >>= 1;
        }
        if ptn != 0x10000 || maxbits > self.tbl_bits {
            return false; // Invalid
        }
        self.max_bits = maxbits;

        // Cut out extra bits which we won't house in the table.
        if maxbits < 16 {
            let ebits = 16 - maxbits;
            for i in 1..=(maxbits as usize) {
                bitptn[i] >>= ebits;
                weight[i] >>= ebits;
            }
        }
        let diffbits;
        if maxbits > HTBL_BITS {
            diffbits = maxbits - HTBL_BITS;
            for i in 1..=(HTBL_BITS as usize) {
                bitptn[i] >>= diffbits;
                weight[i] >>= diffbits;
            }
            let htbl_max = (bitptn[HTBL_BITS as usize]
                + weight[HTBL_BITS as usize] * self.freq[HTBL_BITS as usize])
                as usize;
            let end = 1usize << HTBL_BITS;
            let mut k = htbl_max;
            while k < end {
                self.tbl[k] = 0;
                k += 1;
            }
        } else {
            diffbits = 0;
        }
        self.shift_bits = diffbits;

        // Make the table.
        let tbl_size = 1i32 << HTBL_BITS;
        let len_avail = self.len_avail;
        self.tree_used = 0;
        for i in 0..(len_avail as usize) {
            if self.bitlen[i] == 0 {
                continue;
            }
            // Get a bit pattern
            let len = self.bitlen[i] as usize;
            let ptn = bitptn[len];
            let mut cnt = weight[len];
            if len <= HTBL_BITS as usize {
                // Calculate next bit pattern
                bitptn[len] = ptn + cnt;
                if bitptn[len] > tbl_size {
                    return false; // Invalid
                }
                // Update the table (the C fills the same cells with memcpy doubling).
                let base = ptn as usize;
                while cnt > 0 {
                    cnt -= 1;
                    self.tbl[base + cnt as usize] = i as u16;
                }
                continue;
            }

            // A bit length is too big to be housed to a direct table, so we use a tree model
            // for its extra bits.
            bitptn[len] = ptn + cnt;
            let mut bit: u32 = 1u32 << (diffbits - 1);
            let mut extlen = len as i32 - HTBL_BITS;

            let slot = (ptn >> diffbits) as usize;
            let mut ht: usize;
            if self.tbl[slot] == 0 {
                self.tbl[slot] = (len_avail + self.tree_used) as u16;
                ht = self.tree_used as usize;
                self.tree_used += 1;
                if self.tree_used > self.tree_avail {
                    return false; // Invalid
                }
                self.tree[ht] = (0, 0);
            } else {
                let v = i32::from(self.tbl[slot]);
                if v < len_avail || v >= len_avail + self.tree_used {
                    return false; // Invalid
                }
                ht = (v - len_avail) as usize;
            }
            loop {
                extlen -= 1;
                if extlen <= 0 {
                    break;
                }
                if (ptn as u32) & bit != 0 {
                    if i32::from(self.tree[ht].0) < len_avail {
                        self.tree[ht].0 = (len_avail + self.tree_used) as u16;
                        ht = self.tree_used as usize;
                        self.tree_used += 1;
                        if self.tree_used > self.tree_avail {
                            return false; // Invalid
                        }
                        self.tree[ht] = (0, 0);
                    } else {
                        ht = (i32::from(self.tree[ht].0) - len_avail) as usize;
                    }
                } else if i32::from(self.tree[ht].1) < len_avail {
                    self.tree[ht].1 = (len_avail + self.tree_used) as u16;
                    ht = self.tree_used as usize;
                    self.tree_used += 1;
                    if self.tree_used > self.tree_avail {
                        return false; // Invalid
                    }
                    self.tree[ht] = (0, 0);
                } else {
                    ht = (i32::from(self.tree[ht].1) - len_avail) as usize;
                }
                bit >>= 1;
            }
            if (ptn as u32) & bit != 0 {
                if self.tree[ht].0 != 0 {
                    return false; // Invalid
                }
                self.tree[ht].0 = i as u16;
            } else {
                if self.tree[ht].1 != 0 {
                    return false; // Invalid
                }
                self.tree[ht].1 = i as u16;
            }
        }
        true
    }

    /// `lzh_decode_huffman_tree`.
    fn decode_huffman_tree(&self, rbits: u32, mut c: i32) -> i32 {
        let mut extlen = self.shift_bits;
        while c >= self.len_avail {
            c -= self.len_avail;
            let e = extlen;
            extlen -= 1;
            if e <= 0 || c >= self.tree_used {
                return 0;
            }
            let (l, r) = self.tree[c as usize];
            c = if rbits & (1u32 << extlen) != 0 {
                i32::from(l)
            } else {
                i32::from(r)
            };
        }
        c
    }

    /// `lzh_decode_huffman`.
    #[inline]
    fn decode_huffman(&self, rbits: u32) -> i32 {
        // At first search an index table for a bit pattern. If it fails, search a huffman tree.
        let c = i32::from(self.tbl[(rbits >> self.shift_bits) as usize]);
        if c < self.len_avail || self.len_avail == 0 {
            return c;
        }
        self.decode_huffman_tree(rbits, c)
    }
}

impl LzhDec {
    /// `lzh_decode_init`: `Ok(dec)` / `Err(ARCHIVE_FAILED)` for an unsupported method. `reuse`
    /// is the previous decoder (its buffers and tables are kept like `strm->ds` is in C).
    fn init(
        reuse: Option<Box<LzhDec>>,
        method: &[u8; 3],
    ) -> Result<Box<LzhDec>, (Box<LzhDec>, i32)> {
        let mut ds = reuse.unwrap_or_else(|| {
            Box::new(LzhDec {
                state: 0,
                w_size: 0,
                w_mask: 0,
                w_buff: Vec::new(),
                w_pos: 0,
                copy_pos: 0,
                copy_len: 0,
                br: Br::default(),
                lt: Huffman::default(),
                pt: Huffman::default(),
                blocks_avail: 0,
                pos_pt_len_size: 0,
                pos_pt_len_bits: 0,
                literal_pt_len_size: 0,
                literal_pt_len_bits: 0,
                reading_position: 0,
                loop_: 0,
                error: 0,
                avail_out: 0,
                total_out: 0,
            })
        });
        ds.error = ARCHIVE_FAILED;
        if method[0] != b'l' || method[1] != b'h' {
            return Err((ds, ARCHIVE_FAILED));
        }
        let w_bits: i32 = match method[2] {
            b'5' => 13,                            // 8KiB for window
            b'6' => 15,                            // 32KiB for window
            b'7' => 16,                            // 64KiB for window
            _ => return Err((ds, ARCHIVE_FAILED)), // Not supported.
        };
        ds.error = ARCHIVE_FATAL;
        // Expand a window size up to 128 KiB whatever its original window size is.
        ds.w_size = W_SIZE;
        ds.w_mask = (W_SIZE - 1) as i32;
        if ds.w_buff.is_empty() {
            ds.w_buff = vec![0u8; W_SIZE];
        }
        let w_size = 1usize << w_bits;
        for b in &mut ds.w_buff[W_SIZE - w_size..] {
            *b = 0x20;
        }
        ds.w_pos = 0;
        ds.state = 0;
        ds.pos_pt_len_size = w_bits + 1;
        ds.pos_pt_len_bits = if w_bits == 15 || w_bits == 16 { 5 } else { 4 };
        ds.literal_pt_len_size = PT_BITLEN_SIZE as i32;
        ds.literal_pt_len_bits = 5;
        ds.br.cache_buffer = 0;
        ds.br.cache_avail = 0;

        ds.lt.init(LT_BITLEN_SIZE, 16);
        ds.lt.len_bits = 9;
        ds.pt.init(PT_BITLEN_SIZE, 16);
        ds.error = 0;
        Ok(ds)
    }

    /// `lzh_decode`. Returns `ARCHIVE_OK`, `ARCHIVE_EOF` or `ARCHIVE_FAILED`; the number of
    /// input bytes used is `inp.pos`, the output (if `avail_out != 0`) is `w_buff[..avail_out]`.
    fn decode(&mut self, inp: &mut Input<'_>, last: bool) -> i32 {
        if self.error != 0 {
            return self.error;
        }
        loop {
            let r = if self.state < ST_GET_LITERAL {
                self.read_blocks(inp, last)
            } else {
                self.decode_blocks(inp, last)
            };
            if r != 100 {
                return r;
            }
        }
    }

    fn emit_window(&mut self, s: usize) {
        self.avail_out = s as i32;
        self.total_out += s as i64;
    }

    /// `lzh_read_pt_bitlen`.
    fn read_pt_bitlen(&mut self, inp: &mut Input<'_>, start: i32, end: i32) -> i32 {
        let mut i = start;
        while i < end {
            // bit pattern 000 -> 0, 001 -> 1, ..., 110 -> 6, 1110 -> 7, ..., 1111111111110 -> 16
            if !self.br.read_ahead(inp, 3) {
                return i;
            }
            let mut c = self.br.bits(3);
            if c == 7 {
                if !self.br.read_ahead(inp, 13) {
                    return i;
                }
                c = i32::from(BITLEN_TBL[(self.br.bits(13) & 0x3FF) as usize]);
                if c != 0 {
                    self.br.consume(c - 3);
                } else {
                    return -1; // Invalid data.
                }
            } else {
                self.br.consume(3);
            }
            self.pt.bitlen[i as usize] = c as u8;
            i += 1;
            self.pt.freq[c as usize] += 1;
        }
        i
    }

    /// `lzh_read_blocks`.
    fn read_blocks(&mut self, inp: &mut Input<'_>, last: bool) -> i32 {
        let mut cur = self.state;
        loop {
            match cur {
                ST_RD_BLOCK => {
                    // Read a block number indicates how many blocks we will handle.
                    if !self.br.read_ahead_0(inp, 16) {
                        if !last {
                            // We need following data.
                            return ARCHIVE_OK;
                        }
                        if self.br.has(8) {
                            // It seems there are extra bits: broken data or `last` not set.
                            return self.failed();
                        }
                        if self.w_pos > 0 {
                            self.emit_window(self.w_pos as usize);
                            self.w_pos = 0;
                            return ARCHIVE_OK;
                        }
                        // End of compressed data.
                        return ARCHIVE_EOF;
                    }
                    self.blocks_avail = self.br.bits(16);
                    if self.blocks_avail == 0 {
                        return self.failed();
                    }
                    self.br.consume(16);
                    // Read a literal table compressed in huffman coding.
                    self.pt.len_size = self.literal_pt_len_size;
                    self.pt.len_bits = self.literal_pt_len_bits;
                    self.reading_position = 0;
                    cur = ST_RD_PT_1;
                }
                ST_RD_PT_1 => {
                    // ST_RD_PT_1, ST_RD_PT_2 and ST_RD_PT_4 are used in reading both a literal
                    // table and a position table.
                    let lb = self.pt.len_bits;
                    if !self.br.read_ahead(inp, lb) {
                        if last {
                            return self.failed(); // Truncated data.
                        }
                        self.state = ST_RD_PT_1;
                        return ARCHIVE_OK;
                    }
                    self.pt.len_avail = self.br.bits(lb);
                    self.br.consume(lb);
                    cur = ST_RD_PT_2;
                }
                ST_RD_PT_2 => {
                    if self.pt.len_avail == 0 {
                        // There is no bitlen.
                        let lb = self.pt.len_bits;
                        if !self.br.read_ahead(inp, lb) {
                            if last {
                                return self.failed(); // Truncated data.
                            }
                            self.state = ST_RD_PT_2;
                            return ARCHIVE_OK;
                        }
                        let b = self.br.bits(lb);
                        if !self.pt.make_fake_table(b as u16) {
                            return self.failed(); // Invalid data.
                        }
                        self.br.consume(lb);
                        self.state = if self.reading_position != 0 {
                            ST_GET_LITERAL
                        } else {
                            ST_RD_LITERAL_1
                        };
                        cur = self.state;
                        continue;
                    } else if self.pt.len_avail > self.pt.len_size {
                        return self.failed(); // Invalid data.
                    }
                    self.loop_ = 0;
                    self.pt.freq = [0; 17];
                    if self.pt.len_avail < 3 || self.pt.len_size == self.pos_pt_len_size {
                        self.state = ST_RD_PT_4;
                        cur = ST_RD_PT_4;
                        continue;
                    }
                    cur = ST_RD_PT_3;
                }
                ST_RD_PT_3 => {
                    self.loop_ = self.read_pt_bitlen(inp, self.loop_, 3);
                    if self.loop_ < 3 {
                        if self.loop_ < 0 || last {
                            return self.failed(); // Invalid data.
                        }
                        // Not completed, get following data.
                        self.state = ST_RD_PT_3;
                        return ARCHIVE_OK;
                    }
                    // There are some null in bitlen of the literal.
                    if !self.br.read_ahead(inp, 2) {
                        if last {
                            return self.failed(); // Truncated data.
                        }
                        self.state = ST_RD_PT_3;
                        return ARCHIVE_OK;
                    }
                    let mut c = self.br.bits(2);
                    self.br.consume(2);
                    if c > self.pt.len_avail - 3 {
                        return self.failed(); // Invalid data.
                    }
                    let mut i = 3usize;
                    while c > 0 {
                        c -= 1;
                        self.pt.bitlen[i] = 0;
                        i += 1;
                    }
                    self.loop_ = i as i32;
                    cur = ST_RD_PT_4;
                }
                ST_RD_PT_4 => {
                    let la = self.pt.len_avail;
                    self.loop_ = self.read_pt_bitlen(inp, self.loop_, la);
                    if self.loop_ < la {
                        if self.loop_ < 0 || last {
                            return self.failed(); // Invalid data.
                        }
                        // Not completed, get following data.
                        self.state = ST_RD_PT_4;
                        return ARCHIVE_OK;
                    }
                    if !self.pt.make_huffman_table() {
                        return self.failed(); // Invalid data
                    }
                    if self.reading_position != 0 {
                        self.state = ST_GET_LITERAL;
                        cur = ST_GET_LITERAL;
                        continue;
                    }
                    cur = ST_RD_LITERAL_1;
                }
                ST_RD_LITERAL_1 => {
                    let lb = self.lt.len_bits;
                    if !self.br.read_ahead(inp, lb) {
                        if last {
                            return self.failed(); // Truncated data.
                        }
                        self.state = ST_RD_LITERAL_1;
                        return ARCHIVE_OK;
                    }
                    self.lt.len_avail = self.br.bits(lb);
                    self.br.consume(lb);
                    cur = ST_RD_LITERAL_2;
                }
                ST_RD_LITERAL_2 => {
                    if self.lt.len_avail == 0 {
                        // There is no bitlen.
                        let lb = self.lt.len_bits;
                        if !self.br.read_ahead(inp, lb) {
                            if last {
                                return self.failed(); // Truncated data.
                            }
                            self.state = ST_RD_LITERAL_2;
                            return ARCHIVE_OK;
                        }
                        let b = self.br.bits(lb);
                        if !self.lt.make_fake_table(b as u16) {
                            return self.failed(); // Invalid data
                        }
                        self.br.consume(lb);
                        self.state = ST_RD_POS_DATA_1;
                        cur = ST_RD_POS_DATA_1;
                        continue;
                    } else if self.lt.len_avail > self.lt.len_size {
                        return self.failed(); // Invalid data
                    }
                    self.loop_ = 0;
                    self.lt.freq = [0; 17];
                    cur = ST_RD_LITERAL_3;
                }
                ST_RD_LITERAL_3 => {
                    let mut i = self.loop_;
                    while i < self.lt.len_avail {
                        let mb = self.pt.max_bits;
                        if !self.br.read_ahead(inp, mb) {
                            if last {
                                return self.failed(); // Truncated data.
                            }
                            self.loop_ = i;
                            self.state = ST_RD_LITERAL_3;
                            return ARCHIVE_OK;
                        }
                        let rbits = self.br.bits(mb) as u32;
                        let mut c = self.pt.decode_huffman(rbits);
                        if c > 2 {
                            // 'c' will never be more than eighteen since it's limited by
                            // PT_BITLEN_SIZE.
                            let bl = i32::from(self.pt.bitlen[c as usize]);
                            self.br.consume(bl);
                            c -= 2;
                            self.lt.freq[c as usize] += 1;
                            self.lt.bitlen[i as usize] = c as u8;
                            i += 1;
                        } else if c == 0 {
                            let bl = i32::from(self.pt.bitlen[c as usize]);
                            self.br.consume(bl);
                            self.lt.bitlen[i as usize] = 0;
                            i += 1;
                        } else {
                            // c == 1 or c == 2
                            let n = if c == 1 { 4 } else { 9 };
                            let bl = i32::from(self.pt.bitlen[c as usize]);
                            if !self.br.read_ahead(inp, bl + n) {
                                if last {
                                    return self.failed(); // Truncated data.
                                }
                                self.loop_ = i;
                                self.state = ST_RD_LITERAL_3;
                                return ARCHIVE_OK;
                            }
                            self.br.consume(bl);
                            c = self.br.bits(n);
                            self.br.consume(n);
                            c += if n == 4 { 3 } else { 20 };
                            if i + c > self.lt.len_avail {
                                return self.failed(); // Invalid data
                            }
                            for b in &mut self.lt.bitlen[i as usize..(i + c) as usize] {
                                *b = 0;
                            }
                            i += c;
                        }
                    }
                    if i > self.lt.len_avail || !self.lt.make_huffman_table() {
                        return self.failed(); // Invalid data
                    }
                    cur = ST_RD_POS_DATA_1;
                }
                ST_RD_POS_DATA_1 => {
                    // Read a position table compressed in huffman coding.
                    self.pt.len_size = self.pos_pt_len_size;
                    self.pt.len_bits = self.pos_pt_len_bits;
                    self.reading_position = 1;
                    self.state = ST_RD_PT_1;
                    cur = ST_RD_PT_1;
                }
                ST_GET_LITERAL => return 100,
                _ => return self.failed(),
            }
        }
    }

    fn failed(&mut self) -> i32 {
        self.error = ARCHIVE_FAILED;
        self.error
    }

    /// `lzh_decode_blocks`.
    fn decode_blocks(&mut self, inp: &mut Input<'_>, last: bool) -> i32 {
        let mut bre = Br {
            cache_buffer: self.br.cache_buffer,
            cache_avail: self.br.cache_avail,
        };
        let mut blocks_avail = self.blocks_avail;
        let mut c: i32;
        let mut copy_len = self.copy_len;
        let mut copy_pos = self.copy_pos;
        let mut w_pos = self.w_pos;
        let w_mask = self.w_mask;
        let w_size = self.w_size as i32;
        let lt_max_bits = self.lt.max_bits;
        let pt_max_bits = self.pt.max_bits;
        let mut state = self.state;

        macro_rules! next_data {
            () => {{
                self.br = bre;
                self.blocks_avail = blocks_avail;
                self.state = state;
                self.w_pos = w_pos;
                return ARCHIVE_OK;
            }};
        }

        loop {
            if state == ST_GET_LITERAL {
                loop {
                    if blocks_avail == 0 {
                        // We have decoded all blocks. Let's handle next blocks.
                        self.state = ST_RD_BLOCK;
                        self.br = bre;
                        self.blocks_avail = 0;
                        self.w_pos = w_pos;
                        self.copy_pos = 0;
                        return 100;
                    }
                    if !bre.read_ahead(inp, lt_max_bits) {
                        if !last {
                            next_data!();
                        }
                        // Remaining bits are less than maximum bits but maybe it still remains
                        // as much as we need, so we should try to use it with dummy bits.
                        c = self.lt.decode_huffman(bre.bits_forced(lt_max_bits) as u32);
                        bre.consume(i32::from(self.lt.bitlen[c as usize]));
                        if !bre.has(0) {
                            return self.failed(); // Over read.
                        }
                    } else {
                        c = self.lt.decode_huffman(bre.bits(lt_max_bits) as u32);
                        bre.consume(i32::from(self.lt.bitlen[c as usize]));
                    }
                    blocks_avail -= 1;
                    if c > 255 {
                        // Current block is a match data.
                        break;
                    }
                    // 'c' is exactly a literal code.
                    self.w_buff[w_pos as usize] = c as u8;
                    w_pos += 1;
                    if w_pos >= w_size {
                        w_pos = 0;
                        self.emit_window(w_size as usize);
                        next_data!();
                    }
                }
                // 'c' is the length of a match pattern we have already extracted.
                copy_len = c - 256 + MINMATCH as i32;
                state = ST_GET_POS_1;
            }
            if state == ST_GET_POS_1 {
                // Get a reference position.
                if !bre.read_ahead(inp, pt_max_bits) {
                    if !last {
                        state = ST_GET_POS_1;
                        self.copy_len = copy_len;
                        next_data!();
                    }
                    copy_pos = self.pt.decode_huffman(bre.bits_forced(pt_max_bits) as u32);
                    bre.consume(i32::from(self.pt.bitlen[copy_pos as usize]));
                    if !bre.has(0) {
                        return self.failed(); // Over read.
                    }
                } else {
                    copy_pos = self.pt.decode_huffman(bre.bits(pt_max_bits) as u32);
                    bre.consume(i32::from(self.pt.bitlen[copy_pos as usize]));
                }
                state = ST_GET_POS_2;
            }
            if state == ST_GET_POS_2 {
                if copy_pos > 1 {
                    // We need an additional adjustment number to the position.
                    let p = copy_pos - 1;
                    if !bre.read_ahead(inp, p) {
                        if last {
                            return self.failed(); // Truncated data.
                        }
                        state = ST_GET_POS_2;
                        self.copy_len = copy_len;
                        self.copy_pos = copy_pos;
                        next_data!();
                    }
                    copy_pos = (1 << p) + bre.bits(p);
                    bre.consume(p);
                }
                // The position is actually a distance from the last code we had extracted and
                // thus we have to convert it to a position of the window.
                copy_pos = w_pos.wrapping_sub(copy_pos).wrapping_sub(1) & w_mask;
                state = ST_COPY_DATA;
            }
            if state == ST_COPY_DATA {
                // Copy `copy_len' bytes as extracted data from the window into the output.
                loop {
                    let mut l = copy_len;
                    if copy_pos > w_pos {
                        if l > w_size - copy_pos {
                            l = w_size - copy_pos;
                        }
                    } else if l > w_size - w_pos {
                        l = w_size - w_pos;
                    }
                    // Forward byte copy (identical to memcpy when there is no overlap).
                    for k in 0..l as usize {
                        self.w_buff[w_pos as usize + k] = self.w_buff[copy_pos as usize + k];
                    }
                    w_pos += l;
                    if w_pos == w_size {
                        w_pos = 0;
                        self.emit_window(w_size as usize);
                        if copy_len <= l {
                            state = ST_GET_LITERAL;
                        } else {
                            state = ST_COPY_DATA;
                            self.copy_len = copy_len - l;
                            self.copy_pos = (copy_pos + l) & w_mask;
                        }
                        next_data!();
                    }
                    if copy_len <= l {
                        // A copy of current pattern ended.
                        break;
                    }
                    copy_len -= l;
                    copy_pos = (copy_pos + l) & w_mask;
                }
                state = ST_GET_LITERAL;
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// CRC16 and helpers
// ---------------------------------------------------------------------------------------------

const fn make_crc16_table() -> [u16; 256] {
    let mut t = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u16;
        let mut j = 8;
        while j > 0 {
            crc = (crc >> 1) ^ ((crc & 1) * 0xA001);
            j -= 1;
        }
        t[i] = crc;
        i += 1;
    }
    t
}
static CRC16TBL: [u16; 256] = make_crc16_table();

/// C: `lha_crc16` (the C processes 8 bytes at a time through a second table; the result is the
/// same as the bytewise form).
fn lha_crc16(mut crc: u16, p: &[u8]) -> u16 {
    for &b in p {
        crc = (crc >> 8) ^ CRC16TBL[((crc ^ u16::from(b)) & 0xff) as usize];
    }
    crc
}

/// C: `lha_calcsum`.
fn lha_calcsum(mut sum: u8, p: &[u8]) -> u8 {
    for &b in p {
        sum = sum.wrapping_add(b);
    }
    sum
}

/// C: `lha_check_header_format`.
fn lha_check_header_format(p: &[u8]) -> usize {
    let next_skip_bytes: usize;
    match p[H_METHOD_OFFSET + 3] {
        // "-lh0-" ... "-lh7-" "-lhd-" "-lzs-" "-lz5-"
        b'0'..=b'7' | b'd' | b's' => {
            next_skip_bytes = 4;
            'chk: {
                // b0 == 0 means the end of an LHa archive file.
                if p[0] == 0 {
                    break 'chk;
                }
                if p[H_METHOD_OFFSET] != b'-'
                    || p[H_METHOD_OFFSET + 1] != b'l'
                    || p[H_METHOD_OFFSET + 4] != b'-'
                {
                    break 'chk;
                }
                if p[H_METHOD_OFFSET + 2] == b'h' {
                    // "-lh?-"
                    if p[H_METHOD_OFFSET + 3] == b's' {
                        break 'chk;
                    }
                    if p[H_LEVEL_OFFSET] == 0 {
                        return 0;
                    }
                    if p[H_LEVEL_OFFSET] <= 3 && p[H_ATTR_OFFSET] == 0x20 {
                        return 0;
                    }
                }
                if p[H_METHOD_OFFSET + 2] == b'z' {
                    // LArc extensions: -lzs-,-lz4- and -lz5-
                    if p[H_LEVEL_OFFSET] != 0 {
                        break 'chk;
                    }
                    if p[H_METHOD_OFFSET + 3] == b's'
                        || p[H_METHOD_OFFSET + 3] == b'4'
                        || p[H_METHOD_OFFSET + 3] == b'5'
                    {
                        return 0;
                    }
                }
            }
        }
        b'h' => next_skip_bytes = 1,
        b'z' => next_skip_bytes = 1,
        b'l' => next_skip_bytes = 2,
        b'-' => next_skip_bytes = 3,
        _ => next_skip_bytes = 4,
    }
    next_skip_bytes
}

// ---------------------------------------------------------------------------------------------
// The format
// ---------------------------------------------------------------------------------------------

/// `struct lha`.
struct Lha {
    entry_offset: i64,
    entry_bytes_remaining: i64,
    entry_unconsumed: i64,
    entry_crc_calculated: u16,

    header_size: usize,
    level: u8,
    method: [u8; 3],
    compsize: i64,
    origsize: i64,
    setflag: i32,
    birthtime: i64,
    birthtime_tv_nsec: u32,
    mtime: i64,
    mtime_tv_nsec: u32,
    atime: i64,
    atime_tv_nsec: u32,
    mode: u32,
    uid: i64,
    gid: i64,
    uname: ArchiveString,
    gname: ArchiveString,
    header_crc: u16,
    crc: u16,
    sconv_dir: Option<Arc<StringConv>>,
    sconv_fname: Option<Arc<StringConv>>,
    opt_sconv: Option<Arc<StringConv>>,
    sconvs: SconvCache,

    dirname: ArchiveString,
    filename: ArchiveString,

    dos_attr: u8,
    found_first_header: bool,
    directory: bool,

    decompress_init: bool,
    end_of_entry: bool,
    end_of_entry_cleanup: bool,
    entry_is_compressed: bool,

    strm: Option<Box<LzhDec>>,
}

/// C: `archive_read_support_format_lha`.
pub fn support(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_lha"
    );
    let _ = ar.register_format(
        "lha",
        Box::new(Lha {
            entry_offset: 0,
            entry_bytes_remaining: 0,
            entry_unconsumed: 0,
            entry_crc_calculated: 0,
            header_size: 0,
            level: 0,
            method: [0; 3],
            compsize: 0,
            origsize: 0,
            setflag: 0,
            birthtime: 0,
            birthtime_tv_nsec: 0,
            mtime: 0,
            mtime_tv_nsec: 0,
            atime: 0,
            atime_tv_nsec: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            uname: ArchiveString::new(),
            gname: ArchiveString::new(),
            header_crc: 0,
            crc: 0,
            sconv_dir: None,
            sconv_fname: None,
            opt_sconv: None,
            sconvs: SconvCache::new(),
            dirname: ArchiveString::new(),
            filename: ArchiveString::new(),
            dos_attr: 0,
            found_first_header: false,
            directory: false,
            decompress_init: false,
            end_of_entry: false,
            end_of_entry_cleanup: false,
            entry_is_compressed: false,
            strm: None,
        }),
    );
    Status::Ok
}

/// C: `truncated_error`.
fn truncated_error(ar: &mut ArchiveRead) -> Status {
    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated LHa header");
    Status::Fatal
}

/// Copy the first `n` bytes of a read-ahead window (`None` = the C `NULL`).
fn ahead_vec(ar: &mut ArchiveRead, n: usize) -> Option<Vec<u8>> {
    ar.read_ahead(n).data.map(|d| d[..n].to_vec())
}

impl Lha {
    /// `archive_string_conversion_from_charset(&a->archive, charset, 1)` through the cache; on
    /// failure the error is recorded on the archive.
    fn conv_from_charset(
        &mut self,
        ar: &mut ArchiveRead,
        charset: &str,
        best_effort: bool,
    ) -> Option<Arc<StringConv>> {
        match self.sconvs.from_charset(charset, best_effort) {
            Ok(sc) => Some(sc),
            Err(e) => {
                ar.set_error(e.errno, e.message);
                None
            }
        }
    }

    /// C: `lha_skip_sfx`.
    fn skip_sfx(&mut self, ar: &mut ArchiveRead) -> Status {
        let _ = self;
        let mut window: usize = 4096;
        loop {
            let ahead = ar.read_ahead(window);
            let h = match ahead.data {
                Some(h) => h,
                None => {
                    // Remaining bytes are less than window.
                    window >>= 1;
                    if window < H_SIZE + 3 {
                        return Self::skip_sfx_fatal(ar);
                    }
                    continue;
                }
            };
            let bytes = h.len();
            if bytes < H_SIZE {
                return Self::skip_sfx_fatal(ar);
            }
            // Scan ahead until we find something that looks like the lha header.
            let mut p = 0usize;
            while p + H_SIZE < bytes {
                let next = lha_check_header_format(&h[p..]);
                if next == 0 {
                    ar.read_consume(p as i64);
                    return Status::Ok;
                }
                p += next;
            }
            ar.read_consume(p as i64);
        }
    }

    fn skip_sfx_fatal(ar: &mut ArchiveRead) -> Status {
        ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Couldn't find out LHa header");
        Status::Fatal
    }

    /// C: `lha_read_file_header_0`.
    fn read_file_header_0(&mut self, ar: &mut ArchiveRead) -> Status {
        const H0_FILE_NAME_OFFSET: usize = 22;
        const H0_FIXED_SIZE: usize = 24;
        let Some(p) = ahead_vec(ar, H0_FIXED_SIZE) else {
            return truncated_error(ar);
        };
        self.header_size = p[0] as usize + 2;
        let headersum = p[1];
        self.compsize = i64::from(archive_le32dec(&p[7..]));
        self.origsize = i64::from(archive_le32dec(&p[11..]));
        self.mtime = dos_to_unix(archive_le32dec(&p[15..]));
        let namelen = p[21] as i32;
        let extdsize = self.header_size as i32 - H0_FIXED_SIZE as i32 - namelen;
        if (namelen > 221 || extdsize < 0) && extdsize != -2 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid LHa header");
            return Status::Fatal;
        }
        let Some(p) = ahead_vec(ar, self.header_size) else {
            return truncated_error(ar);
        };
        let namelen = namelen as usize;

        self.filename.strncpy(&p[H0_FILE_NAME_OFFSET..], namelen);
        // When extdsize == -2, A CRC16 value is not present in the header.
        if extdsize >= 0 {
            self.crc = archive_le16dec(&p[H0_FILE_NAME_OFFSET + namelen..]);
            self.setflag |= CRC_IS_SET;
        }
        let sum_calculated = lha_calcsum(0, &p[2..self.header_size]);

        // Read an extended header
        if extdsize > 0 {
            // This extended data is set by 'LHa for UNIX' only. Maybe fixed size.
            let q = &p[H0_FILE_NAME_OFFSET + namelen + 2..];
            if q[0] == b'U' && extdsize == 12 {
                // q[1] is a minor version.
                self.mtime = i64::from(archive_le32dec(&q[2..]));
                self.mode = u32::from(archive_le16dec(&q[6..]));
                self.uid = i64::from(archive_le16dec(&q[8..]));
                self.gid = i64::from(archive_le16dec(&q[10..]));
                self.setflag |= UNIX_MODE_IS_SET;
            }
        }
        ar.read_consume(self.header_size as i64);

        if sum_calculated != headersum {
            ar.set_error(ARCHIVE_ERRNO_MISC, "LHa header sum error");
            return Status::Fatal;
        }
        Status::Ok
    }

    /// C: `lha_read_file_header_1`.
    fn read_file_header_1(&mut self, ar: &mut ArchiveRead) -> Status {
        const H1_FILE_NAME_OFFSET: usize = 22;
        const H1_FIXED_SIZE: usize = 27;
        let mut err = Status::Ok;

        let Some(p) = ahead_vec(ar, H1_FIXED_SIZE) else {
            return truncated_error(ar);
        };
        self.header_size = p[0] as usize + 2;
        let headersum = p[1];
        // Note: An extended header size is included in a compsize.
        self.compsize = i64::from(archive_le32dec(&p[7..]));
        self.origsize = i64::from(archive_le32dec(&p[11..]));
        self.mtime = dos_to_unix(archive_le32dec(&p[15..]));
        let namelen = p[21] as i32;
        // Calculate a padding size. The result will be normally 0 only(?)
        let padding = self.header_size as i32 - H1_FIXED_SIZE as i32 - namelen;

        if namelen > 230 || padding < 0 {
            return Self::invalid_header(ar);
        }
        let Some(p) = ahead_vec(ar, self.header_size) else {
            return truncated_error(ar);
        };
        let namelen = namelen as usize;
        for i in 0..namelen {
            if p[i + H1_FILE_NAME_OFFSET] == 0xff {
                return Self::invalid_header(ar); // Invalid filename.
            }
        }
        self.filename.strncpy(&p[H1_FILE_NAME_OFFSET..], namelen);
        self.crc = archive_le16dec(&p[H1_FILE_NAME_OFFSET + namelen..]);
        self.setflag |= CRC_IS_SET;

        let sum_calculated = lha_calcsum(0, &p[2..self.header_size]);
        // Consume used bytes but not include `next header size' data since it will be consumed
        // in lha_read_file_extended_header().
        ar.read_consume(self.header_size as i64 - 2);

        // Read extended headers
        let mut extdsize = 0usize;
        let err2 = self.read_file_extended_header(
            ar,
            None,
            2,
            (self.compsize.wrapping_add(2)) as u64,
            &mut extdsize,
        );
        if err2 < Status::Warn {
            return err2;
        }
        if err2 < err {
            err = err2;
        }
        // Get a real compressed file size.
        self.compsize = self
            .compsize
            .wrapping_sub((extdsize.wrapping_sub(2)) as i64);

        if self.compsize < 0 {
            return Self::invalid_header(ar); // Invalid compressed file size
        }

        if sum_calculated != headersum {
            ar.set_error(ARCHIVE_ERRNO_MISC, "LHa header sum error");
            return Status::Fatal;
        }
        err
    }

    fn invalid_header(ar: &mut ArchiveRead) -> Status {
        ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid LHa header");
        Status::Fatal
    }

    /// C: `lha_read_file_header_2`.
    fn read_file_header_2(&mut self, ar: &mut ArchiveRead) -> Status {
        const H2_FIXED_SIZE: usize = 24;
        let Some(p) = ahead_vec(ar, H2_FIXED_SIZE) else {
            return truncated_error(ar);
        };
        self.header_size = archive_le16dec(&p[0..]) as usize;
        self.compsize = i64::from(archive_le32dec(&p[7..]));
        self.origsize = i64::from(archive_le32dec(&p[11..]));
        self.mtime = i64::from(archive_le32dec(&p[15..]));
        self.crc = archive_le16dec(&p[21..]);
        self.setflag |= CRC_IS_SET;

        if self.header_size < H2_FIXED_SIZE {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid LHa header size");
            return Status::Fatal;
        }

        let mut header_crc = lha_crc16(0, &p[..H2_FIXED_SIZE]);
        ar.read_consume(H2_FIXED_SIZE as i64);

        // Read extended headers
        let mut extdsize = 0usize;
        let err = self.read_file_extended_header(
            ar,
            Some(&mut header_crc),
            2,
            (self.header_size - H2_FIXED_SIZE) as u64,
            &mut extdsize,
        );
        if err < Status::Warn {
            return err;
        }

        // Calculate a padding size. The result will be normally 0 or 1.
        let padding = self.header_size as i32 - (H2_FIXED_SIZE + extdsize) as i32;
        if padding > 0 {
            let Some(p) = ahead_vec(ar, padding as usize) else {
                return truncated_error(ar);
            };
            header_crc = lha_crc16(header_crc, &p);
            ar.read_consume(i64::from(padding));
        }

        if header_crc != self.header_crc {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "LHa header CRC error");
            return Status::Fatal;
        }
        err
    }

    /// C: `lha_read_file_header_3`.
    fn read_file_header_3(&mut self, ar: &mut ArchiveRead) -> Status {
        const H3_FIXED_SIZE: usize = 28;
        let Some(p) = ahead_vec(ar, H3_FIXED_SIZE) else {
            return truncated_error(ar);
        };
        if archive_le16dec(&p[0..]) != 4 {
            return Self::invalid_header(ar);
        }
        self.header_size = archive_le32dec(&p[24..]) as usize;
        self.compsize = i64::from(archive_le32dec(&p[7..]));
        self.origsize = i64::from(archive_le32dec(&p[11..]));
        self.mtime = i64::from(archive_le32dec(&p[15..]));
        self.crc = archive_le16dec(&p[21..]);
        self.setflag |= CRC_IS_SET;

        if self.header_size < H3_FIXED_SIZE + 4 {
            return Self::invalid_header(ar);
        }
        let mut header_crc = lha_crc16(0, &p[..H3_FIXED_SIZE]);
        ar.read_consume(H3_FIXED_SIZE as i64);

        // Read extended headers
        let mut extdsize = 0usize;
        let err = self.read_file_extended_header(
            ar,
            Some(&mut header_crc),
            4,
            (self.header_size - H3_FIXED_SIZE) as u64,
            &mut extdsize,
        );
        if err < Status::Warn {
            return err;
        }

        if header_crc != self.header_crc {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "LHa header CRC error");
            return Status::Fatal;
        }
        err
    }

    /// C: `lha_read_file_extended_header`.
    fn read_file_extended_header(
        &mut self,
        ar: &mut ArchiveRead,
        mut crc: Option<&mut u16>,
        sizefield_length: usize,
        limitsize: u64,
        total_size: &mut usize,
    ) -> Status {
        const EXT_HEADER_CRC: u8 = 0x00;
        const EXT_FILENAME: u8 = 0x01;
        const EXT_DIRECTORY: u8 = 0x02;
        const EXT_DOS_ATTR: u8 = 0x40;
        const EXT_TIMESTAMP: u8 = 0x41;
        const EXT_FILESIZE: u8 = 0x42;
        const EXT_TIMEZONE: u8 = 0x43;
        const EXT_UTF16_FILENAME: u8 = 0x44;
        const EXT_UTF16_DIRECTORY: u8 = 0x45;
        const EXT_CODEPAGE: u8 = 0x46;
        const EXT_UNIX_MODE: u8 = 0x50;
        const EXT_UNIX_GID_UID: u8 = 0x51;
        const EXT_UNIX_GNAME: u8 = 0x52;
        const EXT_UNIX_UNAME: u8 = 0x53;
        const EXT_UNIX_MTIME: u8 = 0x54;
        const EXT_OS2_NEW_ATTR: u8 = 0x7f;
        const EXT_NEW_ATTR: u8 = 0xff;
        let _ = EXT_TIMEZONE;

        *total_size = sizefield_length;

        loop {
            // Read an extended header size.
            let Some(h) = ahead_vec(ar, sizefield_length) else {
                return truncated_error(ar);
            };
            // Check if the size is the zero indicates the end of the extended header.
            let extdsize: usize = if sizefield_length == 2 {
                archive_le16dec(&h) as usize
            } else {
                archive_le32dec(&h) as usize
            };
            if extdsize == 0 {
                // End of extended header
                if let Some(c) = crc.as_deref_mut() {
                    *c = lha_crc16(*c, &h[..sizefield_length]);
                }
                ar.read_consume(sizefield_length as i64);
                return Status::Ok;
            }

            // Sanity check to the extended header size.
            if (*total_size as u64).wrapping_add(extdsize as u64) > limitsize
                || extdsize <= sizefield_length
            {
                return Self::invalid_ext_header(ar);
            }

            // Read the extended header.
            let Some(h) = ahead_vec(ar, extdsize) else {
                return truncated_error(ar);
            };
            *total_size += extdsize;

            // Get the extended header type.
            let extdtype = h[sizefield_length];
            // Calculate an extended data size.
            let datasize = extdsize - (1 + sizefield_length);
            // Skip an extended header size field and type field.
            let d = &h[sizefield_length + 1..];

            if let Some(c) = crc.as_deref_mut() {
                if extdtype != EXT_HEADER_CRC {
                    *c = lha_crc16(*c, &h);
                }
            }
            match extdtype {
                EXT_HEADER_CRC => {
                    // We only use a header CRC. Following data will not be used.
                    if datasize >= 2 {
                        self.header_crc = archive_le16dec(d);
                        if let Some(c) = crc.as_deref_mut() {
                            *c = lha_crc16(*c, &h[..extdsize - datasize]);
                            // CRC value itself as zero
                            *c = lha_crc16(*c, &[0, 0]);
                            *c = lha_crc16(*c, &d[2..datasize]);
                        }
                    }
                }
                EXT_FILENAME => {
                    if datasize == 0 {
                        // maybe directory header
                        self.filename.empty();
                    } else {
                        if d[0] == 0 {
                            return Self::invalid_ext_header(ar);
                        }
                        self.filename.strncpy(d, datasize);
                    }
                }
                EXT_UTF16_FILENAME => {
                    if datasize == 0 {
                        // maybe directory header
                        self.filename.empty();
                    } else {
                        if datasize & 1 != 0 {
                            // UTF-16 characters take always 2 or 4 bytes
                            return Self::invalid_ext_header(ar);
                        }
                        if d[0] == 0 {
                            return Self::invalid_ext_header(ar);
                        }
                        self.filename.empty();
                        self.filename.append(&d[..datasize]);
                        // Setup a string conversion for a filename.
                        self.sconv_fname = self.conv_from_charset(ar, "UTF-16LE", true);
                        if self.sconv_fname.is_none() {
                            return Status::Fatal;
                        }
                    }
                }
                EXT_DIRECTORY => {
                    if datasize == 0 || d[0] == 0 {
                        // no directory name data. exit this case.
                        return Self::invalid_ext_header(ar);
                    }
                    self.dirname.strncpy(d, datasize);
                    // Convert directory delimiter from 0xFF to '/' for local system.
                    let mut s = self.dirname.as_bytes().to_vec();
                    for b in &mut s {
                        if *b == 0xFF {
                            *b = b'/';
                        }
                    }
                    self.dirname.strncpy(&s, s.len());
                    // Is last character directory separator?
                    if s[s.len() - 1] != b'/' {
                        // invalid directory data
                        return Self::invalid_ext_header(ar);
                    }
                }
                EXT_UTF16_DIRECTORY => {
                    // UTF-16 characters take always 2 or 4 bytes
                    if datasize == 0 || (datasize & 1) != 0 || d[0] == 0 {
                        // no directory name data. exit this case.
                        return Self::invalid_ext_header(ar);
                    }
                    self.dirname.empty();
                    self.dirname.append(&d[..datasize]);
                    self.sconv_dir = self.conv_from_charset(ar, "UTF-16LE", true);
                    if self.sconv_dir.is_none() {
                        return Status::Fatal;
                    }
                    // Convert directory delimiter from 0xFFFF to '/' for local system.
                    let dir_sep: u16 = if cfg!(target_endian = "big") {
                        0x2F00
                    } else {
                        0x002F
                    };
                    let mut s = self.dirname.as_bytes().to_vec();
                    let n = s.len() / 2;
                    for i in 0..n {
                        let v = u16::from_ne_bytes([s[2 * i], s[2 * i + 1]]);
                        if v == 0xFFFF {
                            let b = dir_sep.to_ne_bytes();
                            s[2 * i] = b[0];
                            s[2 * i + 1] = b[1];
                        }
                    }
                    self.dirname.empty();
                    self.dirname.append(&s);
                    // Is last character directory separator?
                    if u16::from_ne_bytes([s[2 * n - 2], s[2 * n - 1]]) != dir_sep {
                        // invalid directory data
                        return Self::invalid_ext_header(ar);
                    }
                }
                EXT_DOS_ATTR => {
                    if datasize == 2 {
                        self.dos_attr = (archive_le16dec(d) & 0xff) as u8;
                    }
                }
                EXT_TIMESTAMP => {
                    if datasize == 8 * 3 {
                        let (s, ns) = ntfs_to_unix(archive_le64dec(d));
                        self.birthtime = s;
                        self.birthtime_tv_nsec = ns;
                        let (s, ns) = ntfs_to_unix(archive_le64dec(&d[8..]));
                        self.mtime = s;
                        self.mtime_tv_nsec = ns;
                        let (s, ns) = ntfs_to_unix(archive_le64dec(&d[16..]));
                        self.atime = s;
                        self.atime_tv_nsec = ns;
                        self.setflag |= BIRTHTIME_IS_SET | ATIME_IS_SET;
                    }
                }
                EXT_FILESIZE => {
                    if datasize == 8 * 2 {
                        self.compsize = archive_le64dec(d) as i64;
                        self.origsize = archive_le64dec(&d[8..]) as i64;
                        if self.compsize < 0 || self.origsize < 0 {
                            return Self::invalid_ext_header(ar);
                        }
                    }
                }
                EXT_CODEPAGE => {
                    // Get an archived filename charset from codepage. This overwrites the
                    // charset specified by hdrcharset option.
                    if datasize == 4 {
                        let cpv = archive_le32dec(d);
                        let charset = if cpv == 65001 {
                            "UTF-8".to_string()
                        } else {
                            format!("CP{}", cpv as i32)
                        };
                        self.sconv_dir = self.conv_from_charset(ar, &charset, true);
                        self.sconv_fname = self.conv_from_charset(ar, &charset, true);
                        if self.sconv_dir.is_none() {
                            return Status::Fatal;
                        }
                        if self.sconv_fname.is_none() {
                            return Status::Fatal;
                        }
                    }
                }
                EXT_UNIX_MODE => {
                    if datasize == 2 {
                        self.mode = u32::from(archive_le16dec(d));
                        self.setflag |= UNIX_MODE_IS_SET;
                    }
                }
                EXT_UNIX_GID_UID => {
                    if datasize == 2 * 2 {
                        self.gid = i64::from(archive_le16dec(d));
                        self.uid = i64::from(archive_le16dec(&d[2..]));
                    }
                }
                EXT_UNIX_GNAME => {
                    if datasize > 0 {
                        self.gname.strncpy(d, datasize);
                    }
                }
                EXT_UNIX_UNAME => {
                    if datasize > 0 {
                        self.uname.strncpy(d, datasize);
                    }
                }
                EXT_UNIX_MTIME => {
                    if datasize == 4 {
                        self.mtime = i64::from(archive_le32dec(d));
                    }
                }
                EXT_OS2_NEW_ATTR => {
                    // This extended header is OS/2 depend.
                    if datasize == 16 {
                        self.dos_attr = (archive_le16dec(d) & 0xff) as u8;
                        self.mode = u32::from(archive_le16dec(&d[2..]));
                        self.gid = i64::from(archive_le16dec(&d[4..]));
                        self.uid = i64::from(archive_le16dec(&d[6..]));
                        self.birthtime = i64::from(archive_le32dec(&d[8..]));
                        self.atime = i64::from(archive_le32dec(&d[12..]));
                        self.setflag |= UNIX_MODE_IS_SET | BIRTHTIME_IS_SET | ATIME_IS_SET;
                    }
                }
                EXT_NEW_ATTR if datasize == 20 => {
                    self.mode = archive_le32dec(d);
                    self.gid = i64::from(archive_le32dec(&d[4..]));
                    self.uid = i64::from(archive_le32dec(&d[8..]));
                    self.birthtime = i64::from(archive_le32dec(&d[12..]));
                    self.atime = i64::from(archive_le32dec(&d[16..]));
                    self.setflag |= UNIX_MODE_IS_SET | BIRTHTIME_IS_SET | ATIME_IS_SET;
                }
                // EXT_TIMEZONE: not supported
                _ => {}
            }

            ar.read_consume(extdsize as i64);
        }
    }

    fn invalid_ext_header(ar: &mut ArchiveRead) -> Status {
        ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid extended LHa header");
        Status::Fatal
    }

    /// C: `lha_end_of_entry`.
    fn end_of_entry(&mut self, ar: &mut ArchiveRead) -> Status {
        let mut r = Status::Eof;
        if !self.end_of_entry_cleanup {
            if (self.setflag & CRC_IS_SET) != 0 && self.crc != self.entry_crc_calculated {
                ar.set_error(ARCHIVE_ERRNO_MISC, "LHa data CRC error");
                r = Status::Warn;
            }
            // End-of-entry cleanup done.
            self.end_of_entry_cleanup = true;
        }
        r
    }

    /// C: `lha_read_data_none`.
    fn read_data_none(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        if self.entry_bytes_remaining == 0 {
            block.offset = self.entry_offset;
            self.end_of_entry = true;
            return Status::Ok;
        }
        // Note: '1' here is a performance optimization.
        let ahead = ar.read_ahead(1);
        if ahead.avail <= 0 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated LHa file data");
            return Status::Fatal;
        }
        let mut bytes_avail = ahead.avail as i64;
        if bytes_avail > self.entry_bytes_remaining {
            bytes_avail = self.entry_bytes_remaining;
        }
        let data = &ahead.data.expect("avail > 0 implies data")[..bytes_avail as usize];
        self.entry_crc_calculated = lha_crc16(self.entry_crc_calculated, data);
        block.data.extend_from_slice(data);
        block.offset = self.entry_offset;
        self.entry_offset += bytes_avail;
        self.entry_bytes_remaining -= bytes_avail;
        if self.entry_bytes_remaining == 0 {
            self.end_of_entry = true;
        }
        self.entry_unconsumed = bytes_avail;
        Status::Ok
    }

    /// C: `lha_read_data_lzh`.
    fn read_data_lzh(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        // If we haven't yet read any data, initialize the decompressor.
        if !self.decompress_init {
            let method = self.method;
            match LzhDec::init(self.strm.take(), &method) {
                Ok(ds) => self.strm = Some(ds),
                Err((ds, _)) => {
                    // Unsupported compression.
                    self.strm = Some(ds);
                    block.offset = 0;
                    ar.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Unsupported lzh compression method -{}{}{}-",
                            method[0] as char, method[1] as char, method[2] as char
                        ),
                    );
                    // We know compressed size; just skip it.
                    self.read_data_skip(ar);
                    return Status::Warn;
                }
            }
            // We've initialized decompression for this stream.
            self.decompress_init = true;
            let ds = self.strm.as_mut().unwrap();
            ds.avail_out = 0;
            ds.total_out = 0;
        }

        // Note: '1' here is a performance optimization.
        let ahead = ar.read_ahead(1);
        if ahead.avail <= 0 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated LHa file body");
            return Status::Fatal;
        }
        let mut bytes_avail = ahead.avail as i64;
        if bytes_avail > self.entry_bytes_remaining {
            bytes_avail = self.entry_bytes_remaining;
        }
        let input = &ahead.data.expect("avail > 0 implies data")[..bytes_avail as usize];
        let mut inp = Input {
            data: input,
            pos: 0,
        };

        let ds = self.strm.as_mut().unwrap();
        ds.avail_out = 0;
        let r = ds.decode(&mut inp, bytes_avail == self.entry_bytes_remaining);
        let total_in = inp.pos as i64;
        let mut failed = false;
        match r {
            ARCHIVE_OK => {}
            ARCHIVE_EOF => self.end_of_entry = true,
            _ => failed = true,
        }
        if failed {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Bad lzh data");
            return Status::Failed;
        }
        self.entry_unconsumed = total_in;
        self.entry_bytes_remaining -= total_in;

        let ds = self.strm.as_ref().unwrap();
        if ds.avail_out != 0 {
            block.offset = self.entry_offset;
            let out = &ds.w_buff[..ds.avail_out as usize];
            block.data.extend_from_slice(out);
            self.entry_crc_calculated = lha_crc16(self.entry_crc_calculated, out);
            self.entry_offset += i64::from(ds.avail_out);
        } else {
            block.offset = self.entry_offset;
            if self.end_of_entry {
                return self.end_of_entry(ar);
            }
        }
        Status::Ok
    }

    /// C: `lha_replace_path_separator`.
    fn replace_path_separator(entry: &mut Entry, level_is_zero: bool) {
        if !level_is_zero {
            return;
        }
        if let Some(wp) = entry.pathname_w() {
            let ws: Vec<u32> = wp
                .iter()
                .map(|&c| {
                    if c == u32::from(b'\\') {
                        u32::from(b'/')
                    } else {
                        c
                    }
                })
                .collect();
            entry.copy_pathname_w(&ws);
        }
        if let Some(wp) = entry.symlink_w() {
            let ws: Vec<u32> = wp
                .iter()
                .map(|&c| {
                    if c == u32::from(b'\\') {
                        u32::from(b'/')
                    } else {
                        c
                    }
                })
                .collect();
            entry.copy_symlink_w(&ws);
        }
    }

    /// Convert `s` (in `sc`) to the wide form: `archive_mstring_copy_mbs_len_l` +
    /// `archive_mstring_get_wcs`. `Err(())` = the conversion failed (C returns `ARCHIVE_FATAL`
    /// after reporting through `Err(Some(msg))`).
    fn to_wide(
        ar: &mut ArchiveRead,
        s: &ArchiveString,
        sc: Option<&StringConv>,
    ) -> Result<Vec<u32>, ()> {
        let mut conv = ArchiveMString::new();
        let mbs: Option<&[u8]> = if s.is_allocated() {
            Some(s.as_bytes())
        } else {
            None
        };
        if conv.copy_mbs_len_l(mbs, s.len(), sc) != 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Pathname cannot be converted from {} to Unicode.",
                    sc.map(|c| c.charset_name()).unwrap_or("")
                ),
            );
            return Err(());
        }
        let (r, w) = conv.get_wcs();
        if r != 0 {
            return Err(());
        }
        Ok(w.map(|w| w.to_vec()).unwrap_or_default())
    }
}

/// C: `lha_parse_linkname`.
fn lha_parse_linkname(linkname: &mut Vec<u32>, pathname: &mut Vec<u32>) -> bool {
    let n = pathname
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(pathname.len());
    if let Some(idx) = pathname[..n].iter().position(|&c| c == u32::from(b'|')) {
        let rest = &pathname[idx + 1..];
        let symlen = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
        *linkname = rest[..symlen].to_vec();
        pathname.truncate(idx);
        return true;
    }
    false
}

impl FormatReader for Lha {
    /// C: `archive_read_format_lha_bid`.
    fn bid(&mut self, ar: &mut ArchiveRead, best_bid: i32) -> i32 {
        // If there's already a better bid than we can ever make, don't bother testing.
        if best_bid > 30 {
            return -1;
        }
        let ahead = ar.read_ahead(H_SIZE);
        let Some(p) = ahead.data else {
            return -1;
        };
        if lha_check_header_format(p) == 0 {
            return 30;
        }
        if p[0] == b'M' && p[1] == b'Z' {
            // PE file
            let mut offset: usize = 0;
            let mut window: usize = 4096;
            while offset < 1024 * 20 {
                let ahead = ar.read_ahead(offset + window);
                let Some(buff) = ahead.data else {
                    // Remaining bytes are less than window.
                    window >>= 1;
                    if window < H_SIZE + 3 {
                        return 0;
                    }
                    continue;
                };
                let bytes_avail = buff.len();
                let mut q = offset;
                while q + H_SIZE < bytes_avail {
                    let next = lha_check_header_format(&buff[q..]);
                    if next == 0 {
                        return 30;
                    }
                    q += next;
                }
                offset = q;
            }
        }
        0
    }

    /// C: `archive_read_format_lha_options`.
    fn options(&mut self, ar: &mut ArchiveRead, key: &str, val: Option<&str>) -> Option<Status> {
        let mut ret = Status::Failed;
        if key == "hdrcharset" {
            match val {
                None | Some("") => {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        "lha: hdrcharset option needs a character-set name",
                    );
                }
                Some(v) => {
                    self.opt_sconv = self.conv_from_charset(ar, v, false);
                    ret = if self.opt_sconv.is_some() {
                        Status::Ok
                    } else {
                        Status::Fatal
                    };
                }
            }
            return Some(ret);
        }
        // Note: The "warn" return is just to inform the options supervisor that we didn't
        // handle it.
        Some(Status::Warn)
    }

    /// C: `archive_read_format_lha_read_header`.
    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        ar.archive.archive_format = ARCHIVE_FORMAT_LHA;
        if ar.archive.archive_format_name.is_none() {
            ar.archive.archive_format_name = Some(Cow::Borrowed("lha"));
        }

        self.decompress_init = false;
        self.end_of_entry = false;
        self.end_of_entry_cleanup = false;
        self.entry_unconsumed = 0;

        let sig = {
            let ahead = ar.read_ahead(H_SIZE);
            ahead.data.map(|p| (p[0], p[1]))
        };
        let (mut sig0, sig1) = match sig {
            Some(s) => s,
            None => {
                // LHa archiver added 0 to the tail of its archive file as the mark of the end
                // of the archive.
                let s = ar.read_ahead(1).data.map(|d| d[0]);
                return match s {
                    None | Some(0) => Status::Eof,
                    _ => truncated_error(ar),
                };
            }
        };
        if !self.found_first_header && sig0 == b'M' && sig1 == b'Z' {
            // This is an executable? Must be self-extracting...
            let err = self.skip_sfx(ar);
            if err < Status::Warn {
                return err;
            }
            match ar.read_ahead(1).data {
                None => return truncated_error(ar),
                Some(d) => sig0 = d[0],
            }
        }
        // signature[0] == 0 means the end of an LHa archive file.
        if sig0 == 0 {
            return Status::Eof;
        }

        // Check the header format and method type.
        let (hdr_ok, level, m) = {
            let ahead = ar.read_ahead(H_SIZE);
            match ahead.data {
                // C reads the same window (the C code does not re-check availability here: the
                // first read-ahead has pinned it, or lha_skip_sfx left at least H_SIZE bytes).
                Some(p) => (
                    lha_check_header_format(p) == 0,
                    p[H_LEVEL_OFFSET],
                    [
                        p[H_METHOD_OFFSET + 1],
                        p[H_METHOD_OFFSET + 2],
                        p[H_METHOD_OFFSET + 3],
                    ],
                ),
                None => (false, 0, [0; 3]),
            }
        };
        if !hdr_ok {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Bad LHa file");
            return Status::Fatal;
        }

        // We've found the first header.
        self.found_first_header = true;
        // Set a default value and common data
        self.header_size = 0;
        self.level = level;
        self.method = m;
        self.directory = &self.method == b"lhd";
        self.entry_is_compressed = !(&self.method == b"lh0" || &self.method == b"lz4");

        self.compsize = 0;
        self.origsize = 0;
        self.setflag = 0;
        self.birthtime = 0;
        self.birthtime_tv_nsec = 0;
        self.mtime = 0;
        self.mtime_tv_nsec = 0;
        self.atime = 0;
        self.atime_tv_nsec = 0;
        self.mode = if self.directory { 0o777 } else { 0o666 };
        self.uid = 0;
        self.gid = 0;
        self.dirname.empty();
        self.filename.empty();
        self.dos_attr = 0;
        if let Some(o) = &self.opt_sconv {
            self.sconv_dir = Some(o.clone());
            self.sconv_fname = Some(o.clone());
        } else {
            self.sconv_dir = None;
            self.sconv_fname = None;
        }

        let err = match level {
            0 => self.read_file_header_0(ar),
            1 => self.read_file_header_1(ar),
            2 => self.read_file_header_2(ar),
            3 => self.read_file_header_3(ar),
            _ => {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Unsupported LHa header level {}", level),
                );
                Status::Fatal
            }
        };
        if err < Status::Warn {
            return err;
        }

        if !self.directory && self.filename.is_empty() {
            // The filename has not been set
            return truncated_error(ar);
        }

        // Make a pathname from a dirname and a filename, after converting to Unicode. This is
        // because codepages might differ between dirname and filename.
        let sconv_dir = self.sconv_dir.clone();
        let sconv_fname = self.sconv_fname.clone();
        let mut pathname = match Lha::to_wide(ar, &self.dirname, sconv_dir.as_deref()) {
            Ok(w) => w,
            Err(()) => return Status::Fatal,
        };
        let fname_w = match Lha::to_wide(ar, &self.filename, sconv_fname.as_deref()) {
            Ok(w) => w,
            Err(()) => return Status::Fatal,
        };
        pathname.extend_from_slice(&fname_w);
        let mut linkname: Vec<u32> = Vec::new();

        if (self.mode & AE_IFMT) == AE_IFLNK {
            // Extract the symlink-name if it's included in the pathname.
            if !lha_parse_linkname(&mut linkname, &mut pathname) {
                // We couldn't get the symlink-name.
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Unknown symlink-name");
                return Status::Failed;
            }
        } else {
            // Make sure a file-type is set. The mode has been overridden if it is in the
            // extended data.
            self.mode = (self.mode & !AE_IFMT) | if self.directory { AE_IFDIR } else { AE_IFREG };
        }
        if (self.setflag & UNIX_MODE_IS_SET) == 0 && (self.dos_attr & 1) != 0 {
            self.mode &= !0o222; // read only.
        }

        // Set basic file parameters.
        entry.copy_pathname_w(&pathname);
        if !linkname.is_empty() {
            entry.copy_symlink_w(&linkname);
        } else {
            entry.set_symlink(None::<&[u8]>);
        }
        // When a header level is 0, there is a possibility that a pathname and a symlink has
        // '\' character, a directory separator in DOS/Windows. So we should convert it to '/'.
        Self::replace_path_separator(entry, self.level == 0);

        entry.set_mode(self.mode);
        entry.set_uid(self.uid);
        entry.set_gid(self.gid);
        if !self.uname.is_empty() {
            entry.set_uname(self.uname.as_bytes());
        }
        if !self.gname.is_empty() {
            entry.set_gname(self.gname.as_bytes());
        }
        if self.setflag & BIRTHTIME_IS_SET != 0 {
            entry.set_birthtime(self.birthtime, i64::from(self.birthtime_tv_nsec));
            entry.set_ctime(self.birthtime, i64::from(self.birthtime_tv_nsec));
        } else {
            entry.unset_birthtime();
            entry.unset_ctime();
        }
        entry.set_mtime(self.mtime, i64::from(self.mtime_tv_nsec));
        if self.setflag & ATIME_IS_SET != 0 {
            entry.set_atime(self.atime, i64::from(self.atime_tv_nsec));
        } else {
            entry.unset_atime();
        }
        if self.directory || entry.symlink().is_some() {
            entry.unset_size();
        } else {
            entry.set_size(self.origsize);
        }

        // Prepare variables used to read a file content.
        self.entry_bytes_remaining = self.compsize;
        if self.entry_bytes_remaining < 0 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid LHa entry size");
            return Status::Fatal;
        }
        self.entry_offset = 0;
        self.entry_crc_calculated = 0;

        // This file does not have a content.
        if self.directory || self.compsize == 0 {
            self.end_of_entry = true;
        }

        ar.archive.archive_format_name = Some(Cow::Owned(format!(
            "lha -{}{}{}-",
            self.method[0] as char, self.method[1] as char, self.method[2] as char
        )));

        err
    }

    /// C: `archive_read_format_lha_read_data`.
    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        if self.entry_unconsumed != 0 {
            // Consume as much as the decompressor actually used.
            ar.read_consume(self.entry_unconsumed);
            self.entry_unconsumed = 0;
        }
        if self.end_of_entry {
            block.offset = self.entry_offset;
            return self.end_of_entry(ar);
        }

        if self.entry_is_compressed {
            self.read_data_lzh(ar, block)
        } else {
            // No compression.
            self.read_data_none(ar, block)
        }
    }

    /// C: `archive_read_format_lha_read_data_skip`.
    fn read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        if self.entry_unconsumed != 0 {
            // Consume as much as the decompressor actually used.
            ar.read_consume(self.entry_unconsumed);
            self.entry_unconsumed = 0;
        }

        // if we've already read to end of data, we're done.
        if self.end_of_entry_cleanup {
            return Status::Ok;
        }

        // If the length is at the beginning, we can skip the compressed data much more quickly.
        let bytes_skipped = ar.read_consume(self.entry_bytes_remaining);
        if bytes_skipped < 0 {
            return Status::Fatal;
        }

        // This entry is finished and done.
        self.end_of_entry_cleanup = true;
        self.end_of_entry = true;
        Status::Ok
    }

    fn cleanup(&mut self, _ar: &mut ArchiveRead) -> Status {
        self.strm = None;
        Status::Ok
    }
}
