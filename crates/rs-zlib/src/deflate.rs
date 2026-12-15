// Port of zlib 1.3.1 deflate.c (Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler; zlib licence, see
// LICENSE.zlib).
//
// DEVIATION: the C works on a `z_stream` whose next_in/avail_in/next_out/avail_out the caller sets before each
// call. Here those four are the `input` / `output` slices of each call (an `Io` inside), and `deflate()` returns
// how many bytes it consumed and produced. total_in/total_out/adler/data_type/msg live in the `Deflater`.
// Buffers are limited to u32::MAX bytes per call, as the C `uInt` avail fields are.
use crate::adler32::adler32;
use crate::consts::*;
use crate::crc32::crc32;
use crate::gzheader::GzHeader;
use crate::trees::*;
use crate::zutil::*;

const INIT_STATE: i32 = 42; // zlib header -> BUSY_STATE
const GZIP_STATE: i32 = 57; // gzip header -> BUSY_STATE | EXTRA_STATE
const EXTRA_STATE: i32 = 69; // gzip extra block -> NAME_STATE
const NAME_STATE: i32 = 73; // gzip file name -> COMMENT_STATE
const COMMENT_STATE: i32 = 91; // gzip comment -> HCRC_STATE
const HCRC_STATE: i32 = 103; // gzip header CRC -> BUSY_STATE
const BUSY_STATE: i32 = 113; // deflate -> FINISH_STATE
const FINISH_STATE: i32 = 666; // stream complete

const MIN_LOOKAHEAD: u32 = (MAX_MATCH + MIN_MATCH + 1) as u32;
const WIN_INIT: u64 = MAX_MATCH as u64;
const TOO_FAR: u32 = 4096;
const MAX_STORED: u32 = 65535;

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockState {
    NeedMore,      // block not completed, need more input or more output
    BlockDone,     // block flush performed
    FinishStarted, // finish started, need only more output at next deflate
    FinishDone,    // finish done, accept no more input or output
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompressFunc {
    Stored,
    Fast,
    Slow,
}

struct Config {
    good_length: u16, // reduce lazy search above this match length
    max_lazy: u16,    // do not perform lazy search above this match length
    nice_length: u16, // quit search above this match length
    max_chain: u16,
    func: CompressFunc,
}

const fn cfg(
    good_length: u16,
    max_lazy: u16,
    nice_length: u16,
    max_chain: u16,
    func: CompressFunc,
) -> Config {
    Config {
        good_length,
        max_lazy,
        nice_length,
        max_chain,
        func,
    }
}

// C: deflate.c:configuration_table
static CONFIGURATION_TABLE: [Config; 10] = [
    cfg(0, 0, 0, 0, CompressFunc::Stored),       // 0: store only
    cfg(4, 4, 8, 4, CompressFunc::Fast),         // 1: max speed, no lazy matches
    cfg(4, 5, 16, 8, CompressFunc::Fast),        // 2
    cfg(4, 6, 32, 32, CompressFunc::Fast),       // 3
    cfg(4, 4, 16, 16, CompressFunc::Slow),       // 4: lazy matches
    cfg(8, 16, 32, 32, CompressFunc::Slow),      // 5
    cfg(8, 16, 128, 128, CompressFunc::Slow),    // 6
    cfg(8, 32, 128, 256, CompressFunc::Slow),    // 7
    cfg(32, 128, 258, 1024, CompressFunc::Slow), // 8
    cfg(32, 258, 258, 4096, CompressFunc::Slow), // 9: max compression
];

// C: deflate.c:RANK. rank Z_BLOCK between Z_NO_FLUSH and Z_PARTIAL_FLUSH
fn rank(f: i32) -> i32 {
    (f * 2) - (if f > 4 { 9 } else { 0 })
}

/// The caller's buffers for one call (C: strm->next_in/avail_in/next_out/avail_out).
pub(crate) struct Io<'a, 'b> {
    pub inp: &'a [u8],
    pub ipos: usize,
    pub out: &'b mut [u8],
    pub opos: usize,
}

impl Io<'_, '_> {
    #[inline]
    fn avail_in(&self) -> u32 {
        (self.inp.len() - self.ipos).min(u32::MAX as usize) as u32
    }
    #[inline]
    fn avail_out(&self) -> u32 {
        (self.out.len() - self.opos).min(u32::MAX as usize) as u32
    }
}

enum Dst {
    Window(usize),
    Out,
}

/// A compression stream (C: `z_stream` + `deflate_state`).
#[derive(Clone)]
pub struct Deflater {
    // the z_stream fields that outlive a call
    pub(crate) total_in: u64,
    pub(crate) total_out: u64,
    pub(crate) adler: u32,
    pub(crate) data_type: i32,
    pub(crate) msg: Option<&'static str>,

    pub(crate) status: i32,
    pub(crate) pending_buf: Vec<u8>, // output still pending (the symbol buffer is overlaid at `sym_buf`)
    pub(crate) pending_buf_size: u64,
    pending_out: usize, // next pending byte to output to the stream (index in pending_buf)
    pub(crate) pending: usize, // nb of bytes in the pending buffer
    pub(crate) wrap: i32, // bit 0 true for zlib, bit 1 true for gzip
    gzhead: Option<GzHeader>,
    gzindex: usize,
    method: u8,
    last_flush: i32,

    w_size: u32,
    w_bits: u32,
    w_mask: u32,
    pub(crate) window: Vec<u8>,
    window_size: u64,
    prev: Vec<u16>,
    head: Vec<u16>,
    ins_h: u32,
    hash_size: u32,
    hash_bits: u32,
    hash_mask: u32,
    hash_shift: u32,
    block_start: i64,
    match_length: u32,
    prev_match: u32,
    match_available: i32,
    strstart: u32,
    match_start: u32,
    lookahead: u32,
    prev_length: u32,
    max_chain_length: u32,
    max_lazy_match: u32,
    pub(crate) level: i32,
    pub(crate) strategy: i32,
    good_match: u32,
    nice_match: i32,

    // used by trees.c
    pub(crate) dyn_ltree: Vec<CtData>,
    pub(crate) dyn_dtree: Vec<CtData>,
    pub(crate) bl_tree: Vec<CtData>,
    pub(crate) l_max_code: i32,
    pub(crate) d_max_code: i32,
    pub(crate) bl_max_code: i32,
    pub(crate) bl_count: [u16; MAX_BITS + 1],
    pub(crate) heap: [i32; HEAP_SIZE],
    pub(crate) heap_len: i32,
    pub(crate) heap_max: i32,
    pub(crate) depth: [u8; HEAP_SIZE],
    pub(crate) sym_buf: usize, // offset of the symbol buffer in pending_buf
    pub(crate) sym_next: u32,
    sym_end: u32,
    pub(crate) opt_len: u64,
    pub(crate) static_len: u64,
    pub(crate) matches: u32,
    insert: u32,
    pub(crate) bi_buf: u16,
    pub(crate) bi_valid: i32,
    high_water: u64,
}

impl Deflater {
    /// C: `deflateInit2`. Returns the error code (Z_STREAM_ERROR) on invalid parameters.
    pub fn new(
        level: i32,
        method: i32,
        window_bits: i32,
        mem_level: i32,
        strategy: i32,
    ) -> Result<Deflater, i32> {
        let mut level = level;
        let mut window_bits = window_bits;
        let mut wrap = 1;
        if level == Z_DEFAULT_COMPRESSION {
            level = 6;
        }
        if window_bits < 0 {
            // suppress zlib wrapper
            wrap = 0;
            if window_bits < -15 {
                return Err(Z_STREAM_ERROR);
            }
            window_bits = -window_bits;
        } else if window_bits > 15 {
            wrap = 2; // write gzip wrapper instead
            window_bits -= 16;
        }
        if mem_level < 1
            || mem_level > MAX_MEM_LEVEL
            || method != Z_DEFLATED
            || window_bits < 8
            || window_bits > 15
            || level < 0
            || level > 9
            || strategy < 0
            || strategy > Z_FIXED
            || (window_bits == 8 && wrap != 1)
        {
            return Err(Z_STREAM_ERROR);
        }
        if window_bits == 8 {
            window_bits = 9; // until 256-byte window bug fixed
        }
        let w_bits = window_bits as u32;
        let w_size = 1u32 << w_bits;
        let hash_bits = mem_level as u32 + 7;
        let hash_size = 1u32 << hash_bits;
        let lit_bufsize = 1u32 << (mem_level + 6); // 16K elements by default
        let mut s = Deflater {
            total_in: 0,
            total_out: 0,
            adler: 0,
            data_type: Z_UNKNOWN,
            msg: None,
            status: INIT_STATE, // to pass state test in deflateReset()
            pending_buf: vec![0u8; lit_bufsize as usize * 4],
            pending_buf_size: lit_bufsize as u64 * 4,
            pending_out: 0,
            pending: 0,
            wrap,
            gzhead: None,
            gzindex: 0,
            method: method as u8,
            last_flush: 0,
            w_size,
            w_bits,
            w_mask: w_size - 1,
            window: vec![0u8; w_size as usize * 2],
            window_size: 0,
            prev: vec![0u16; w_size as usize],
            head: vec![0u16; hash_size as usize],
            ins_h: 0,
            hash_size,
            hash_bits,
            hash_mask: hash_size - 1,
            hash_shift: (hash_bits + MIN_MATCH as u32 - 1) / MIN_MATCH as u32,
            block_start: 0,
            match_length: 0,
            prev_match: 0,
            match_available: 0,
            strstart: 0,
            match_start: 0,
            lookahead: 0,
            prev_length: 0,
            max_chain_length: 0,
            max_lazy_match: 0,
            level,
            strategy,
            good_match: 0,
            nice_match: 0,
            dyn_ltree: vec![CtData::default(); HEAP_SIZE],
            dyn_dtree: vec![CtData::default(); 2 * D_CODES + 1],
            bl_tree: vec![CtData::default(); 2 * BL_CODES + 1],
            l_max_code: 0,
            d_max_code: 0,
            bl_max_code: 0,
            bl_count: [0; MAX_BITS + 1],
            heap: [0; HEAP_SIZE],
            heap_len: 0,
            heap_max: 0,
            depth: [0; HEAP_SIZE],
            // sym_buf starts one-fourth of the way into pending_buf (the C overlays the two buffers)
            sym_buf: lit_bufsize as usize,
            sym_next: 0,
            sym_end: (lit_bufsize - 1) * 3,
            opt_len: 0,
            static_len: 0,
            matches: 0,
            insert: 0,
            bi_buf: 0,
            bi_valid: 0,
            high_water: 0,
        };
        s.reset();
        Ok(s)
    }

    #[inline]
    pub(crate) fn put_byte(&mut self, c: u8) {
        self.pending_buf[self.pending] = c;
        self.pending += 1;
    }

    // C: deflate.c:UPDATE_HASH
    #[inline]
    fn update_hash(&self, h: u32, c: u8) -> u32 {
        ((h << self.hash_shift) ^ c as u32) & self.hash_mask
    }

    // C: deflate.c:INSERT_STRING. Returns match_head.
    #[inline]
    fn insert_string(&mut self, str: u32) -> u32 {
        self.ins_h = self.update_hash(self.ins_h, self.window[str as usize + (MIN_MATCH - 1)]);
        let mh = self.head[self.ins_h as usize];
        self.prev[(str & self.w_mask) as usize] = mh;
        self.head[self.ins_h as usize] = str as u16;
        mh as u32
    }

    // C: deflate.c:CLEAR_HASH
    fn clear_hash(&mut self) {
        let n = self.hash_size as usize;
        self.head[n - 1] = 0;
        for h in &mut self.head[..n - 1] {
            *h = 0;
        }
    }

    // C: deflate.c:slide_hash
    fn slide_hash(&mut self) {
        let wsize = self.w_size;
        for p in self.head.iter_mut() {
            let m = *p as u32;
            *p = if m >= wsize { (m - wsize) as u16 } else { 0 };
        }
        for p in self.prev.iter_mut() {
            let m = *p as u32;
            *p = if m >= wsize { (m - wsize) as u16 } else { 0 };
        }
    }

    // C: deflate.c:read_buf
    fn read_buf(&mut self, io: &mut Io, dst: Dst, size: u32) -> u32 {
        let mut len = io.avail_in();
        if len > size {
            len = size;
        }
        if len == 0 {
            return 0;
        }
        let src = &io.inp[io.ipos..io.ipos + len as usize];
        match dst {
            Dst::Window(off) => self.window[off..off + len as usize].copy_from_slice(src),
            Dst::Out => io.out[io.opos..io.opos + len as usize].copy_from_slice(src),
        }
        if self.wrap == 1 {
            self.adler = adler32(self.adler, src);
        } else if self.wrap == 2 {
            self.adler = crc32(self.adler, src);
        }
        io.ipos += len as usize;
        self.total_in += len as u64;
        len
    }

    // C: deflate.c:fill_window
    fn fill_window(&mut self, io: &mut Io) {
        let wsize = self.w_size;
        loop {
            let mut more = (self
                .window_size
                .wrapping_sub(self.lookahead as u64)
                .wrapping_sub(self.strstart as u64)) as u32;
            // If the window is almost full and there is insufficient lookahead, move the upper half to the lower
            // one to make room in the upper half.
            if self.strstart >= wsize + (wsize - MIN_LOOKAHEAD) {
                let n = wsize.wrapping_sub(more) as usize;
                self.window
                    .copy_within(wsize as usize..wsize as usize + n, 0);
                self.match_start = self.match_start.wrapping_sub(wsize);
                self.strstart -= wsize; // we now have strstart >= MAX_DIST
                self.block_start -= wsize as i64;
                if self.insert > self.strstart {
                    self.insert = self.strstart;
                }
                self.slide_hash();
                more += wsize;
            }
            if io.avail_in() == 0 {
                break;
            }
            let n = self.read_buf(
                io,
                Dst::Window((self.strstart + self.lookahead) as usize),
                more,
            );
            self.lookahead += n;
            // Initialize the hash value now that we have some input:
            if self.lookahead + self.insert >= MIN_MATCH as u32 {
                let mut str = self.strstart - self.insert;
                self.ins_h = self.window[str as usize] as u32;
                self.ins_h = self.update_hash(self.ins_h, self.window[str as usize + 1]);
                while self.insert != 0 {
                    self.ins_h =
                        self.update_hash(self.ins_h, self.window[str as usize + MIN_MATCH - 1]);
                    self.prev[(str & self.w_mask) as usize] = self.head[self.ins_h as usize];
                    self.head[self.ins_h as usize] = str as u16;
                    str += 1;
                    self.insert -= 1;
                    if self.lookahead + self.insert < MIN_MATCH as u32 {
                        break;
                    }
                }
            }
            // If the whole input has less than MIN_MATCH bytes, ins_h is garbage, but this is not important since
            // only literal bytes will be emitted.
            if !(self.lookahead < MIN_LOOKAHEAD && io.avail_in() != 0) {
                break;
            }
        }
        // If the WIN_INIT bytes after the end of the current data have never been written, then zero those bytes
        // in order to avoid memory check reports of the use of uninitialized bytes by the longest match routines.
        if self.high_water < self.window_size {
            let curr = self.strstart as u64 + self.lookahead as u64;
            if self.high_water < curr {
                // Previous high water mark below current data -- zero WIN_INIT bytes or up to end of window
                let mut init = self.window_size - curr;
                if init > WIN_INIT {
                    init = WIN_INIT;
                }
                for b in &mut self.window[curr as usize..(curr + init) as usize] {
                    *b = 0;
                }
                self.high_water = curr + init;
            } else if self.high_water < curr + WIN_INIT {
                // High water mark at or above current data, but below current data plus WIN_INIT
                let mut init = curr + WIN_INIT - self.high_water;
                if init > self.window_size - self.high_water {
                    init = self.window_size - self.high_water;
                }
                for b in
                    &mut self.window[self.high_water as usize..(self.high_water + init) as usize]
                {
                    *b = 0;
                }
                self.high_water += init;
            }
        }
    }

    /// C: `deflateSetDictionary`
    pub fn set_dictionary(&mut self, dictionary: &[u8]) -> i32 {
        if !self.state_ok() {
            return Z_STREAM_ERROR;
        }
        let wrap = self.wrap;
        if wrap == 2 || (wrap == 1 && self.status != INIT_STATE) || self.lookahead != 0 {
            return Z_STREAM_ERROR;
        }
        let mut dictionary = dictionary;
        // when using zlib wrappers, compute Adler-32 for provided dictionary
        if wrap == 1 {
            self.adler = adler32(self.adler, dictionary);
        }
        self.wrap = 0; // avoid computing Adler-32 in read_buf
                       // if dictionary would fill window, just replace the history
        if dictionary.len() >= self.w_size as usize {
            if wrap == 0 {
                // already empty otherwise
                self.clear_hash();
                self.strstart = 0;
                self.block_start = 0;
                self.insert = 0;
            }
            dictionary = &dictionary[dictionary.len() - self.w_size as usize..];
            // use the tail
        }
        // insert dictionary into window and hash
        let mut empty: [u8; 0] = [];
        let mut io = Io {
            inp: dictionary,
            ipos: 0,
            out: &mut empty,
            opos: 0,
        };
        self.fill_window(&mut io);
        while self.lookahead >= MIN_MATCH as u32 {
            let mut str = self.strstart;
            let mut n = self.lookahead - (MIN_MATCH as u32 - 1);
            loop {
                self.ins_h =
                    self.update_hash(self.ins_h, self.window[str as usize + MIN_MATCH - 1]);
                self.prev[(str & self.w_mask) as usize] = self.head[self.ins_h as usize];
                self.head[self.ins_h as usize] = str as u16;
                str += 1;
                n -= 1;
                if n == 0 {
                    break;
                }
            }
            self.strstart = str;
            self.lookahead = MIN_MATCH as u32 - 1;
            self.fill_window(&mut io);
        }
        self.strstart += self.lookahead;
        self.block_start = self.strstart as i64;
        self.insert = self.lookahead;
        self.lookahead = 0;
        self.match_length = MIN_MATCH as u32 - 1;
        self.prev_length = MIN_MATCH as u32 - 1;
        self.match_available = 0;
        self.wrap = wrap;
        Z_OK
    }

    /// C: `deflateGetDictionary`: the (at most w_size) most recent bytes of history.
    pub fn get_dictionary(&mut self) -> (i32, Vec<u8>) {
        if !self.state_ok() {
            return (Z_STREAM_ERROR, Vec::new());
        }
        let mut len = self.strstart + self.lookahead;
        if len > self.w_size {
            len = self.w_size;
        }
        let end = (self.strstart + self.lookahead) as usize;
        (Z_OK, self.window[end - len as usize..end].to_vec())
    }

    // C: deflateStateCheck. A `Deflater` always has a state; only the status can be corrupt (never, here).
    fn state_ok(&self) -> bool {
        matches!(
            self.status,
            INIT_STATE
                | GZIP_STATE
                | EXTRA_STATE
                | NAME_STATE
                | COMMENT_STATE
                | HCRC_STATE
                | BUSY_STATE
                | FINISH_STATE
        )
    }

    /// C: `deflateResetKeep`
    pub fn reset_keep(&mut self) -> i32 {
        self.total_in = 0;
        self.total_out = 0;
        self.msg = None;
        self.data_type = Z_UNKNOWN;
        self.pending = 0;
        self.pending_out = 0;
        if self.wrap < 0 {
            self.wrap = -self.wrap; // was made negative by deflate(..., Z_FINISH);
        }
        self.status = if self.wrap == 2 {
            GZIP_STATE
        } else {
            INIT_STATE
        };
        // crc32(0, Z_NULL, 0) and adler32(0, Z_NULL, 0) are the initial values 0 and 1
        self.adler = if self.wrap == 2 { 0 } else { 1 };
        self.last_flush = -2;
        self.tr_init();
        Z_OK
    }

    // C: deflate.c:lm_init
    fn lm_init(&mut self) {
        self.window_size = 2 * self.w_size as u64;
        self.clear_hash();
        // Set the default configuration parameters:
        let c = &CONFIGURATION_TABLE[self.level as usize];
        self.max_lazy_match = c.max_lazy as u32;
        self.good_match = c.good_length as u32;
        self.nice_match = c.nice_length as i32;
        self.max_chain_length = c.max_chain as u32;
        self.strstart = 0;
        self.block_start = 0;
        self.lookahead = 0;
        self.insert = 0;
        self.match_length = MIN_MATCH as u32 - 1;
        self.prev_length = MIN_MATCH as u32 - 1;
        self.match_available = 0;
        self.ins_h = 0;
    }

    /// C: `deflateReset`
    pub fn reset(&mut self) -> i32 {
        let ret = self.reset_keep();
        if ret == Z_OK {
            self.lm_init();
        }
        ret
    }

    /// C: `deflateSetHeader`
    pub fn set_header(&mut self, head: GzHeader) -> i32 {
        if !self.state_ok() || self.wrap != 2 {
            return Z_STREAM_ERROR;
        }
        self.gzhead = Some(head);
        Z_OK
    }

    /// C: `deflatePending`: (ret, pending bytes, bits in the bit buffer)
    pub fn pending(&self) -> (i32, u32, i32) {
        (Z_OK, self.pending as u32, self.bi_valid)
    }

    /// C: `deflatePrime`
    pub fn prime(&mut self, bits: i32, value: i32) -> i32 {
        if !self.state_ok() {
            return Z_STREAM_ERROR;
        }
        if bits < 0 || bits > 16 || self.sym_buf < self.pending_out + ((BUF_SIZE as usize + 7) >> 3)
        {
            return Z_BUF_ERROR;
        }
        let mut bits = bits;
        let mut value = value;
        loop {
            let mut put = BUF_SIZE - self.bi_valid;
            if put > bits {
                put = bits;
            }
            self.bi_buf |= (((value & ((1 << put) - 1)) << self.bi_valid) as u32) as u16;
            self.bi_valid += put;
            self.tr_flush_bits();
            value >>= put;
            bits -= put;
            if bits == 0 {
                break;
            }
        }
        Z_OK
    }

    /// C: `deflateParams`. The C flushes through the stream's current next_in/next_out; here `input` is the
    /// input the caller has not yet consumed and `output` the space for what the flush produces.
    /// Returns (ret, consumed, produced).
    pub fn params(
        &mut self,
        level: i32,
        strategy: i32,
        input: &[u8],
        output: &mut [u8],
    ) -> (i32, usize, usize) {
        if !self.state_ok() {
            return (Z_STREAM_ERROR, 0, 0);
        }
        let mut level = level;
        if level == Z_DEFAULT_COMPRESSION {
            level = 6;
        }
        if level < 0 || level > 9 || strategy < 0 || strategy > Z_FIXED {
            return (Z_STREAM_ERROR, 0, 0);
        }
        let func = CONFIGURATION_TABLE[self.level as usize].func;
        let (mut consumed, mut produced) = (0usize, 0usize);
        if (strategy != self.strategy || func != CONFIGURATION_TABLE[level as usize].func)
            && self.last_flush != -2
        {
            // Flush the last buffer:
            let (err, ci, co) = self.deflate(input, output, Z_BLOCK);
            consumed = ci;
            produced = co;
            if err == Z_STREAM_ERROR {
                return (err, consumed, produced);
            }
            if (input.len() - consumed) != 0
                || (self.strstart as i64 - self.block_start) + self.lookahead as i64 != 0
            {
                return (Z_BUF_ERROR, consumed, produced);
            }
        }
        if self.level != level {
            if self.level == 0 && self.matches != 0 {
                if self.matches == 1 {
                    self.slide_hash();
                } else {
                    self.clear_hash();
                }
                self.matches = 0;
            }
            self.level = level;
            let c = &CONFIGURATION_TABLE[level as usize];
            self.max_lazy_match = c.max_lazy as u32;
            self.good_match = c.good_length as u32;
            self.nice_match = c.nice_length as i32;
            self.max_chain_length = c.max_chain as u32;
        }
        self.strategy = strategy;
        (Z_OK, consumed, produced)
    }

    /// C: `deflateTune`
    pub fn tune(
        &mut self,
        good_length: i32,
        max_lazy: i32,
        nice_length: i32,
        max_chain: i32,
    ) -> i32 {
        if !self.state_ok() {
            return Z_STREAM_ERROR;
        }
        self.good_match = good_length as u32;
        self.max_lazy_match = max_lazy as u32;
        self.nice_match = nice_length;
        self.max_chain_length = max_chain as u32;
        Z_OK
    }

    /// C: `deflateBound`
    pub fn bound(&self, source_len: u64) -> u64 {
        // upper bound for fixed blocks with 9-bit literals and length 255
        let fixedlen = source_len + (source_len >> 3) + (source_len >> 8) + (source_len >> 9) + 4;
        // upper bound for stored blocks with length 127 (memLevel == 1)
        let storelen = source_len + (source_len >> 5) + (source_len >> 7) + (source_len >> 11) + 7;
        // compute wrapper length
        let wraplen: u64 = match self.wrap {
            0 => 0,
            1 => 6 + if self.strstart != 0 { 4 } else { 0 },
            2 => {
                let mut w = 18u64;
                if let Some(h) = &self.gzhead {
                    if h.extra.is_some() {
                        w += 2 + h.extra_len as u64;
                    }
                    if let Some(n) = &h.name {
                        // do { wraplen++ } while (*str++): the length up to and including the first zero
                        w += n
                            .iter()
                            .position(|&c| c == 0)
                            .map_or(n.len() as u64, |p| p as u64)
                            + 1;
                    }
                    if let Some(c) = &h.comment {
                        w += c
                            .iter()
                            .position(|&c| c == 0)
                            .map_or(c.len() as u64, |p| p as u64)
                            + 1;
                    }
                    if h.hcrc != 0 {
                        w += 2;
                    }
                }
                w
            }
            _ => 6,
        };
        // if not default parameters, return one of the conservative bounds
        if self.w_bits != 15 || self.hash_bits != 8 + 7 {
            return (if self.w_bits <= self.hash_bits && self.level != 0 {
                fixedlen
            } else {
                storelen
            }) + wraplen;
        }
        // default settings: return tight bound for that case -- ~0.03% overhead plus a small constant
        source_len + (source_len >> 12) + (source_len >> 14) + (source_len >> 25) + 13 - 6 + wraplen
    }

    // C: deflate.c:putShortMSB
    fn put_short_msb(&mut self, b: u32) {
        self.put_byte((b >> 8) as u8);
        self.put_byte((b & 0xff) as u8);
    }

    // C: deflate.c:flush_pending
    fn flush_pending(&mut self, io: &mut Io) {
        self.tr_flush_bits();
        let mut len = self.pending as u32;
        if len > io.avail_out() {
            len = io.avail_out();
        }
        if len == 0 {
            return;
        }
        let l = len as usize;
        io.out[io.opos..io.opos + l]
            .copy_from_slice(&self.pending_buf[self.pending_out..self.pending_out + l]);
        io.opos += l;
        self.pending_out += l;
        self.total_out += l as u64;
        self.pending -= l;
        if self.pending == 0 {
            self.pending_out = 0;
        }
    }

    // C: deflate.c:HCRC_UPDATE
    fn hcrc_update(&mut self, beg: usize) {
        if self.gzhead.as_ref().is_some_and(|h| h.hcrc != 0) && self.pending > beg {
            self.adler = crc32(self.adler, &self.pending_buf[beg..self.pending]);
        }
    }

    /// C: `deflate`. Returns (ret, bytes of `input` consumed, bytes of `output` produced).
    pub fn deflate(&mut self, input: &[u8], output: &mut [u8], flush: i32) -> (i32, usize, usize) {
        let mut io = Io {
            inp: input,
            ipos: 0,
            out: output,
            opos: 0,
        };
        let r = self.deflate_io(&mut io, flush);
        (r, io.ipos, io.opos)
    }

    fn err_return(&mut self, err: i32) -> i32 {
        self.msg = Some(err_msg(err));
        err
    }

    fn deflate_io(&mut self, io: &mut Io, flush: i32) -> i32 {
        if !self.state_ok() || flush > Z_BLOCK || flush < 0 {
            return Z_STREAM_ERROR;
        }
        if self.status == FINISH_STATE && flush != Z_FINISH {
            return self.err_return(Z_STREAM_ERROR);
        }
        if io.avail_out() == 0 {
            return self.err_return(Z_BUF_ERROR);
        }
        let old_flush = self.last_flush; // value of flush param for previous deflate call
        self.last_flush = flush;

        // Flush as much pending output as possible
        if self.pending != 0 {
            self.flush_pending(io);
            if io.avail_out() == 0 {
                // Since avail_out is 0, deflate will be called again with more output space, but possibly with
                // both pending and avail_in equal to zero. There won't be anything to do, but this is not an
                // error situation so make sure we return OK instead of BUF_ERROR at next call of deflate:
                self.last_flush = -1;
                return Z_OK;
            }
        // Make sure there is something to do and avoid duplicate consecutive flushes. For repeated and useless
        // calls with Z_FINISH, we keep returning Z_STREAM_END instead of Z_BUF_ERROR.
        } else if io.avail_in() == 0 && rank(flush) <= rank(old_flush) && flush != Z_FINISH {
            return self.err_return(Z_BUF_ERROR);
        }

        // User must not provide more input after the first FINISH:
        if self.status == FINISH_STATE && io.avail_in() != 0 {
            return self.err_return(Z_BUF_ERROR);
        }

        // Write the header
        if self.status == INIT_STATE && self.wrap == 0 {
            self.status = BUSY_STATE;
        }
        if self.status == INIT_STATE {
            // zlib header
            let mut header: u32 = ((Z_DEFLATED as u32) + ((self.w_bits - 8) << 4)) << 8;
            let level_flags: u32 = if self.strategy >= Z_HUFFMAN_ONLY || self.level < 2 {
                0
            } else if self.level < 6 {
                1
            } else if self.level == 6 {
                2
            } else {
                3
            };
            header |= level_flags << 6;
            if self.strstart != 0 {
                header |= PRESET_DICT;
            }
            header += 31 - (header % 31);
            self.put_short_msb(header);
            // Save the adler32 of the preset dictionary:
            if self.strstart != 0 {
                self.put_short_msb(self.adler >> 16);
                self.put_short_msb(self.adler & 0xffff);
            }
            self.adler = 1; // adler32(0L, Z_NULL, 0)
            self.status = BUSY_STATE;
            // Compression must start with an empty pending buffer
            self.flush_pending(io);
            if self.pending != 0 {
                self.last_flush = -1;
                return Z_OK;
            }
        }
        if self.status == GZIP_STATE {
            // gzip header
            self.adler = crc32(0, &[]);
            self.put_byte(31);
            self.put_byte(139);
            self.put_byte(8);
            match self.gzhead.clone() {
                None => {
                    for _ in 0..5 {
                        self.put_byte(0);
                    }
                    let xfl = if self.level == 9 {
                        2
                    } else if self.strategy >= Z_HUFFMAN_ONLY || self.level < 2 {
                        4
                    } else {
                        0
                    };
                    self.put_byte(xfl);
                    self.put_byte(OS_CODE);
                    self.status = BUSY_STATE;
                    // Compression must start with an empty pending buffer
                    self.flush_pending(io);
                    if self.pending != 0 {
                        self.last_flush = -1;
                        return Z_OK;
                    }
                }
                Some(h) => {
                    self.put_byte(
                        (if h.text != 0 { 1 } else { 0 })
                            + (if h.hcrc != 0 { 2 } else { 0 })
                            + (if h.extra.is_none() { 0 } else { 4 })
                            + (if h.name.is_none() { 0 } else { 8 })
                            + (if h.comment.is_none() { 0 } else { 16 }),
                    );
                    self.put_byte((h.time & 0xff) as u8);
                    self.put_byte(((h.time >> 8) & 0xff) as u8);
                    self.put_byte(((h.time >> 16) & 0xff) as u8);
                    self.put_byte(((h.time >> 24) & 0xff) as u8);
                    let xfl = if self.level == 9 {
                        2
                    } else if self.strategy >= Z_HUFFMAN_ONLY || self.level < 2 {
                        4
                    } else {
                        0
                    };
                    self.put_byte(xfl);
                    self.put_byte((h.os & 0xff) as u8);
                    if h.extra.is_some() {
                        self.put_byte((h.extra_len & 0xff) as u8);
                        self.put_byte(((h.extra_len >> 8) & 0xff) as u8);
                    }
                    if h.hcrc != 0 {
                        self.adler = crc32(self.adler, &self.pending_buf[..self.pending]);
                    }
                    self.gzindex = 0;
                    self.status = EXTRA_STATE;
                }
            }
        }
        if self.status == EXTRA_STATE {
            if let Some(mut extra) = self.gzhead.as_ref().and_then(|h| h.extra.clone()) {
                // the C reads `extra_len & 0xffff` bytes from the caller's buffer; a shorter Vec is zero padded
                let extra_len = self.gzhead.as_ref().map_or(0, |h| h.extra_len) & 0xffff;
                extra.resize(extra_len as usize, 0);
                let mut beg = self.pending; // start of bytes to update crc
                let mut left = extra_len - self.gzindex as u32;
                while self.pending as u64 + left as u64 > self.pending_buf_size {
                    let copy = (self.pending_buf_size - self.pending as u64) as usize;
                    let (p, gi) = (self.pending, self.gzindex);
                    self.pending_buf[p..p + copy].copy_from_slice(&extra[gi..gi + copy]);
                    self.pending = self.pending_buf_size as usize;
                    self.hcrc_update(beg);
                    self.gzindex += copy;
                    self.flush_pending(io);
                    if self.pending != 0 {
                        self.last_flush = -1;
                        return Z_OK;
                    }
                    beg = 0;
                    left -= copy as u32;
                }
                let (p, gi, l) = (self.pending, self.gzindex, left as usize);
                self.pending_buf[p..p + l].copy_from_slice(&extra[gi..gi + l]);
                self.pending += l;
                self.hcrc_update(beg);
                self.gzindex = 0;
            }
            self.status = NAME_STATE;
        }
        if self.status == NAME_STATE {
            if let Some(name) = self.gzhead.as_ref().and_then(|h| h.name.clone()) {
                let mut beg = self.pending; // start of bytes to update crc
                loop {
                    if self.pending as u64 == self.pending_buf_size {
                        self.hcrc_update(beg);
                        self.flush_pending(io);
                        if self.pending != 0 {
                            self.last_flush = -1;
                            return Z_OK;
                        }
                        beg = 0;
                    }
                    let val = name.get(self.gzindex).copied().unwrap_or(0);
                    self.gzindex += 1;
                    self.put_byte(val);
                    if val == 0 {
                        break;
                    }
                }
                self.hcrc_update(beg);
                self.gzindex = 0;
            }
            self.status = COMMENT_STATE;
        }
        if self.status == COMMENT_STATE {
            if let Some(comment) = self.gzhead.as_ref().and_then(|h| h.comment.clone()) {
                let mut beg = self.pending; // start of bytes to update crc
                loop {
                    if self.pending as u64 == self.pending_buf_size {
                        self.hcrc_update(beg);
                        self.flush_pending(io);
                        if self.pending != 0 {
                            self.last_flush = -1;
                            return Z_OK;
                        }
                        beg = 0;
                    }
                    let val = comment.get(self.gzindex).copied().unwrap_or(0);
                    self.gzindex += 1;
                    self.put_byte(val);
                    if val == 0 {
                        break;
                    }
                }
                self.hcrc_update(beg);
            }
            self.status = HCRC_STATE;
        }
        if self.status == HCRC_STATE {
            if self.gzhead.as_ref().is_some_and(|h| h.hcrc != 0) {
                if self.pending as u64 + 2 > self.pending_buf_size {
                    self.flush_pending(io);
                    if self.pending != 0 {
                        self.last_flush = -1;
                        return Z_OK;
                    }
                }
                self.put_byte((self.adler & 0xff) as u8);
                self.put_byte(((self.adler >> 8) & 0xff) as u8);
                self.adler = crc32(0, &[]);
            }
            self.status = BUSY_STATE;
            // Compression must start with an empty pending buffer
            self.flush_pending(io);
            if self.pending != 0 {
                self.last_flush = -1;
                return Z_OK;
            }
        }

        // Start a new block or continue the current one.
        if io.avail_in() != 0
            || self.lookahead != 0
            || (flush != Z_NO_FLUSH && self.status != FINISH_STATE)
        {
            let bstate = if self.level == 0 {
                self.deflate_stored(io, flush)
            } else if self.strategy == Z_HUFFMAN_ONLY {
                self.deflate_huff(io, flush)
            } else if self.strategy == Z_RLE {
                self.deflate_rle(io, flush)
            } else {
                match CONFIGURATION_TABLE[self.level as usize].func {
                    CompressFunc::Stored => self.deflate_stored(io, flush),
                    CompressFunc::Fast => self.deflate_fast(io, flush),
                    CompressFunc::Slow => self.deflate_slow(io, flush),
                }
            };
            if bstate == BlockState::FinishStarted || bstate == BlockState::FinishDone {
                self.status = FINISH_STATE;
            }
            if bstate == BlockState::NeedMore || bstate == BlockState::FinishStarted {
                if io.avail_out() == 0 {
                    self.last_flush = -1; // avoid BUF_ERROR next call, see above
                }
                return Z_OK;
                // If flush != Z_NO_FLUSH && avail_out == 0, the next call of deflate should use the same flush
                // parameter to make sure that the flush is complete. So we don't have to output an empty block
                // here, this will be done at next call.
            }
            if bstate == BlockState::BlockDone {
                if flush == Z_PARTIAL_FLUSH {
                    self.tr_align();
                } else if flush != Z_BLOCK {
                    // FULL_FLUSH or SYNC_FLUSH
                    self.tr_stored_block(None, 0, 0);
                    // For a full flush, this empty block will be recognized as a special marker by inflate_sync().
                    if flush == Z_FULL_FLUSH {
                        self.clear_hash(); // forget history
                        if self.lookahead == 0 {
                            self.strstart = 0;
                            self.block_start = 0;
                            self.insert = 0;
                        }
                    }
                }
                self.flush_pending(io);
                if io.avail_out() == 0 {
                    self.last_flush = -1; // avoid BUF_ERROR at next call, see above
                    return Z_OK;
                }
            }
        }

        if flush != Z_FINISH {
            return Z_OK;
        }
        if self.wrap <= 0 {
            return Z_STREAM_END;
        }

        // Write the trailer
        if self.wrap == 2 {
            let a = self.adler;
            self.put_byte((a & 0xff) as u8);
            self.put_byte(((a >> 8) & 0xff) as u8);
            self.put_byte(((a >> 16) & 0xff) as u8);
            self.put_byte(((a >> 24) & 0xff) as u8);
            let t = self.total_in;
            self.put_byte((t & 0xff) as u8);
            self.put_byte(((t >> 8) & 0xff) as u8);
            self.put_byte(((t >> 16) & 0xff) as u8);
            self.put_byte(((t >> 24) & 0xff) as u8);
        } else {
            self.put_short_msb(self.adler >> 16);
            self.put_short_msb(self.adler & 0xffff);
        }
        self.flush_pending(io);
        // If avail_out is zero, the application will call deflate again to flush the rest.
        if self.wrap > 0 {
            self.wrap = -self.wrap; // write the trailer only once!
        }
        if self.pending != 0 {
            Z_OK
        } else {
            Z_STREAM_END
        }
    }

    /// C: `deflateEnd`: returns Z_DATA_ERROR when the stream was discarded in the middle of data.
    pub fn end(self) -> i32 {
        if !self.state_ok() {
            return Z_STREAM_ERROR;
        }
        if self.status == BUSY_STATE {
            Z_DATA_ERROR
        } else {
            Z_OK
        }
    }

    /// C: `deflateCopy`
    pub fn copy(&self) -> Result<Deflater, i32> {
        if !self.state_ok() {
            return Err(Z_STREAM_ERROR);
        }
        Ok(self.clone())
    }

    pub fn total_in(&self) -> u64 {
        self.total_in
    }
    pub fn total_out(&self) -> u64 {
        self.total_out
    }
    pub fn adler(&self) -> u64 {
        self.adler as u64
    }
    pub fn data_type(&self) -> i32 {
        self.data_type
    }
    pub fn msg(&self) -> Option<String> {
        self.msg.map(|s| s.to_string())
    }

    // C: deflate.c:longest_match (the non-UNALIGNED_OK, non-FASTEST version)
    fn longest_match(&mut self, mut cur_match: u32) -> u32 {
        let mut chain_length = self.max_chain_length; // max hash chain length
        let scan = self.strstart as usize; // current string
        let mut best_len = self.prev_length as i32; // best match length so far
        let mut nice_match = self.nice_match; // stop if match long enough
        let max_dist = self.w_size - MIN_LOOKAHEAD;
        let limit = if self.strstart > max_dist {
            self.strstart - max_dist
        } else {
            0
        };
        let wmask = self.w_mask;
        let strend = scan + MAX_MATCH;
        let w = &self.window;
        let mut scan_end1 = w[scan + best_len as usize - 1];
        let mut scan_end = w[scan + best_len as usize];
        // Do not waste too much time if we already have a good match:
        if self.prev_length >= self.good_match {
            chain_length >>= 2;
        }
        // Do not look for matches beyond the end of the input. This is necessary to make deflate deterministic.
        if (nice_match as u32) > self.lookahead {
            nice_match = self.lookahead as i32;
        }
        loop {
            let m = cur_match as usize;
            // Skip to next match if the match length cannot increase or if the match length is less than 2.
            if !(w[m + best_len as usize] != scan_end
                || w[m + best_len as usize - 1] != scan_end1
                || w[m] != w[scan]
                || w[m + 1] != w[scan + 1])
            {
                // scan[2] and match[2] are always equal when the other bytes match, given that the hash keys are
                // equal and that HASH_BITS >= 8. We check for insufficient lookahead only every 8th comparison.
                let mut sc = scan + 2;
                let mut mt = m + 2;
                loop {
                    let mut all = true;
                    for _ in 0..8 {
                        sc += 1;
                        mt += 1;
                        if w[sc] != w[mt] {
                            all = false;
                            break;
                        }
                    }
                    if !all || sc >= strend {
                        break;
                    }
                }
                let len = MAX_MATCH as i32 - (strend - sc) as i32;
                if len > best_len {
                    self.match_start = cur_match;
                    best_len = len;
                    if len >= nice_match {
                        break;
                    }
                    scan_end1 = w[scan + best_len as usize - 1];
                    scan_end = w[scan + best_len as usize];
                }
            }
            cur_match = self.prev[(cur_match & wmask) as usize] as u32;
            if cur_match > limit {
                chain_length -= 1;
                if chain_length != 0 {
                    continue;
                }
            }
            break;
        }
        if best_len as u32 <= self.lookahead {
            return best_len as u32;
        }
        self.lookahead
    }

    // C: deflate.c:FLUSH_BLOCK_ONLY
    fn flush_block_only(&mut self, io: &mut Io, last: i32) {
        let buf = if self.block_start >= 0 {
            Some(self.block_start as usize)
        } else {
            None
        };
        self.tr_flush_block(buf, (self.strstart as i64 - self.block_start) as u64, last);
        self.block_start = self.strstart as i64;
        self.flush_pending(io);
    }

    // C: deflate.c:_tr_tally_lit
    fn tally_lit(&mut self, c: u8) -> bool {
        let p = self.sym_buf + self.sym_next as usize;
        self.pending_buf[p] = 0;
        self.pending_buf[p + 1] = 0;
        self.pending_buf[p + 2] = c;
        self.sym_next += 3;
        self.dyn_ltree[c as usize].fc = self.dyn_ltree[c as usize].fc.wrapping_add(1);
        self.sym_next == self.sym_end
    }

    // C: deflate.c:_tr_tally_dist
    fn tally_dist(&mut self, distance: u32, length: u32) -> bool {
        let len = length as u8;
        let mut dist = distance as u16;
        let p = self.sym_buf + self.sym_next as usize;
        self.pending_buf[p] = dist as u8;
        self.pending_buf[p + 1] = (dist >> 8) as u8;
        self.pending_buf[p + 2] = len;
        self.sym_next += 3;
        dist = dist.wrapping_sub(1);
        let st = statics();
        let lc = st.length_code[len as usize] as usize + LITERALS + 1;
        self.dyn_ltree[lc].fc = self.dyn_ltree[lc].fc.wrapping_add(1);
        let dc = d_code(st, dist as u32);
        self.dyn_dtree[dc].fc = self.dyn_dtree[dc].fc.wrapping_add(1);
        self.sym_next == self.sym_end
    }

    // C: deflate.c:deflate_stored
    fn deflate_stored(&mut self, io: &mut Io, flush: i32) -> BlockState {
        // Smallest worthy block size when not flushing or finishing.
        let mut min_block = (self.pending_buf_size - 5).min(self.w_size as u64) as u32;
        let mut len: u32;
        let mut left: u32;
        let mut have: u32;
        let mut last: u32 = 0;
        let mut used = io.avail_in();
        loop {
            // Set len to the maximum size block that we can copy directly with the available input data and
            // output space. Set left to how much of that would be copied from what's left in the window.
            len = MAX_STORED; // maximum deflate stored block length
            have = ((self.bi_valid as u32).wrapping_add(42)) >> 3; // number of header bytes
            if io.avail_out() < have {
                // need room for header
                break;
            }
            // maximum stored block length that will fit in avail_out:
            have = io.avail_out() - have;
            left = (self.strstart as i64 - self.block_start) as u32; // bytes left in window
            if len as u64 > left as u64 + io.avail_in() as u64 {
                len = left.wrapping_add(io.avail_in()); // limit len to the input
            }
            if len > have {
                len = have; // limit len to the output
            }
            // If the stored block would be less than min_block in length, or if unable to copy all of the
            // available input when flushing, then try copying to the window and the pending buffer instead.
            if len < min_block
                && ((len == 0 && flush != Z_FINISH)
                    || flush == Z_NO_FLUSH
                    || len != left.wrapping_add(io.avail_in()))
            {
                break;
            }
            // Make a dummy stored block in pending to get the header bytes, including any pending bits.
            last = if flush == Z_FINISH && len == left.wrapping_add(io.avail_in()) {
                1
            } else {
                0
            };
            self.tr_stored_block(None, 0, last as i32);
            // Replace the lengths in the dummy stored block with len.
            let p = self.pending;
            self.pending_buf[p - 4] = len as u8;
            self.pending_buf[p - 3] = (len >> 8) as u8;
            self.pending_buf[p - 2] = !len as u8;
            self.pending_buf[p - 1] = (!len >> 8) as u8;
            // Write the stored block header bytes.
            self.flush_pending(io);
            // Copy uncompressed bytes from the window to next_out.
            if left != 0 {
                if left > len {
                    left = len;
                }
                let (l, bs) = (left as usize, self.block_start as usize);
                io.out[io.opos..io.opos + l].copy_from_slice(&self.window[bs..bs + l]);
                io.opos += l;
                self.total_out += l as u64;
                self.block_start += left as i64;
                len -= left;
            }
            // Copy uncompressed bytes directly from next_in to next_out, updating the check value.
            if len != 0 {
                self.read_buf(io, Dst::Out, len);
                io.opos += len as usize;
                self.total_out += len as u64;
            }
            if last != 0 {
                break;
            }
        }

        // Update the sliding window with the last s->w_size bytes of the copied data, or append all of the copied
        // data to the existing window if less than s->w_size bytes were copied. Also update the number of bytes to
        // insert in the hash tables, in the event that deflateParams() switches to a non-zero compression level.
        used -= io.avail_in(); // number of input bytes directly copied
        if used != 0 {
            // If any input was used, then no unused input remains in the window, therefore
            // s->block_start == s->strstart.
            if used >= self.w_size {
                // supplant the previous history
                self.matches = 2; // clear hash
                let w = self.w_size as usize;
                self.window[..w].copy_from_slice(&io.inp[io.ipos - w..io.ipos]);
                self.strstart = self.w_size;
                self.insert = self.strstart;
            } else {
                if self.window_size - self.strstart as u64 <= used as u64 {
                    // Slide the window down.
                    self.strstart -= self.w_size;
                    let n = self.strstart as usize;
                    self.window
                        .copy_within(self.w_size as usize..self.w_size as usize + n, 0);
                    if self.matches < 2 {
                        self.matches += 1; // add a pending slide_hash()
                    }
                    if self.insert > self.strstart {
                        self.insert = self.strstart;
                    }
                }
                let (ss, u) = (self.strstart as usize, used as usize);
                self.window[ss..ss + u].copy_from_slice(&io.inp[io.ipos - u..io.ipos]);
                self.strstart += used;
                self.insert += used.min(self.w_size - self.insert);
            }
            self.block_start = self.strstart as i64;
        }
        if self.high_water < self.strstart as u64 {
            self.high_water = self.strstart as u64;
        }

        // If the last block was written to next_out, then done.
        if last != 0 {
            return BlockState::FinishDone;
        }

        // If flushing and all input has been consumed, then done.
        if flush != Z_NO_FLUSH
            && flush != Z_FINISH
            && io.avail_in() == 0
            && self.strstart as i64 == self.block_start
        {
            return BlockState::BlockDone;
        }

        // Fill the window with any remaining input.
        have = (self.window_size - self.strstart as u64) as u32;
        if io.avail_in() > have && self.block_start >= self.w_size as i64 {
            // Slide the window down.
            self.block_start -= self.w_size as i64;
            self.strstart -= self.w_size;
            let n = self.strstart as usize;
            self.window
                .copy_within(self.w_size as usize..self.w_size as usize + n, 0);
            if self.matches < 2 {
                self.matches += 1; // add a pending slide_hash()
            }
            have += self.w_size; // more space now
            if self.insert > self.strstart {
                self.insert = self.strstart;
            }
        }
        if have > io.avail_in() {
            have = io.avail_in();
        }
        if have != 0 {
            let ss = self.strstart as usize;
            self.read_buf(io, Dst::Window(ss), have);
            self.strstart += have;
            self.insert += have.min(self.w_size - self.insert);
        }
        if self.high_water < self.strstart as u64 {
            self.high_water = self.strstart as u64;
        }

        // There was not enough avail_out to write a complete worthy or flushed stored block to next_out. Write a
        // stored block to pending instead, if we have enough input for a worthy block, or if flushing and there
        // is enough room for the remaining input as a stored block in the pending buffer.
        have = (self.bi_valid as u32).wrapping_add(42) >> 3; // number of header bytes
                                                             // maximum stored block length that will fit in pending:
        have = (self.pending_buf_size - have as u64).min(MAX_STORED as u64) as u32;
        min_block = have.min(self.w_size);
        left = (self.strstart as i64 - self.block_start) as u32;
        if left >= min_block
            || ((left != 0 || flush == Z_FINISH)
                && flush != Z_NO_FLUSH
                && io.avail_in() == 0
                && left <= have)
        {
            len = left.min(have);
            last = if flush == Z_FINISH && io.avail_in() == 0 && len == left {
                1
            } else {
                0
            };
            self.tr_stored_block(Some(self.block_start as usize), len as u64, last as i32);
            self.block_start += len as i64;
            self.flush_pending(io);
        }

        // We've done all we can with the available input and output.
        if last != 0 {
            BlockState::FinishStarted
        } else {
            BlockState::NeedMore
        }
    }

    // C: deflate.c:deflate_fast
    fn deflate_fast(&mut self, io: &mut Io, flush: i32) -> BlockState {
        let max_dist = self.w_size - MIN_LOOKAHEAD;
        loop {
            // Make sure that we always have enough lookahead, except at the end of the input file.
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window(io);
                if self.lookahead < MIN_LOOKAHEAD && flush == Z_NO_FLUSH {
                    return BlockState::NeedMore;
                }
                if self.lookahead == 0 {
                    break; // flush the current block
                }
            }
            // Insert the string window[strstart .. strstart + 2] in the dictionary, and set hash_head to the head
            // of the hash chain:
            let mut hash_head = 0u32;
            if self.lookahead >= MIN_MATCH as u32 {
                hash_head = self.insert_string(self.strstart);
            }
            // Find the longest match, discarding those <= prev_length. At this point we have always
            // match_length < MIN_MATCH
            if hash_head != 0 && self.strstart.wrapping_sub(hash_head) <= max_dist {
                self.match_length = self.longest_match(hash_head);
                // longest_match() sets match_start
            }
            let bflush;
            if self.match_length >= MIN_MATCH as u32 {
                bflush = self.tally_dist(
                    self.strstart.wrapping_sub(self.match_start),
                    self.match_length - MIN_MATCH as u32,
                );
                self.lookahead -= self.match_length;
                // Insert new strings in the hash table only if the match length is not too large. This saves time
                // but degrades compression.
                if self.match_length <= self.max_lazy_match && self.lookahead >= MIN_MATCH as u32 {
                    self.match_length -= 1; // string at strstart already in table
                    loop {
                        self.strstart += 1;
                        self.insert_string(self.strstart);
                        // strstart never exceeds WSIZE-MAX_MATCH, so there are always MIN_MATCH bytes ahead.
                        self.match_length -= 1;
                        if self.match_length == 0 {
                            break;
                        }
                    }
                    self.strstart += 1;
                } else {
                    self.strstart += self.match_length;
                    self.match_length = 0;
                    self.ins_h = self.window[self.strstart as usize] as u32;
                    self.ins_h =
                        self.update_hash(self.ins_h, self.window[self.strstart as usize + 1]);
                    // If lookahead < MIN_MATCH, ins_h is garbage, but it does not matter since it will be
                    // recomputed at next deflate call.
                }
            } else {
                // No match, output a literal byte
                bflush = self.tally_lit(self.window[self.strstart as usize]);
                self.lookahead -= 1;
                self.strstart += 1;
            }
            if bflush {
                self.flush_block_only(io, 0);
                if io.avail_out() == 0 {
                    return BlockState::NeedMore;
                }
            }
        }
        self.insert = if self.strstart < MIN_MATCH as u32 - 1 {
            self.strstart
        } else {
            MIN_MATCH as u32 - 1
        };
        if flush == Z_FINISH {
            self.flush_block_only(io, 1);
            if io.avail_out() == 0 {
                return BlockState::FinishStarted;
            }
            return BlockState::FinishDone;
        }
        if self.sym_next != 0 {
            self.flush_block_only(io, 0);
            if io.avail_out() == 0 {
                return BlockState::NeedMore;
            }
        }
        BlockState::BlockDone
    }

    // C: deflate.c:deflate_slow
    fn deflate_slow(&mut self, io: &mut Io, flush: i32) -> BlockState {
        let max_dist = self.w_size - MIN_LOOKAHEAD;
        // Process the input block.
        loop {
            // Make sure that we always have enough lookahead, except at the end of the input file.
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window(io);
                if self.lookahead < MIN_LOOKAHEAD && flush == Z_NO_FLUSH {
                    return BlockState::NeedMore;
                }
                if self.lookahead == 0 {
                    break; // flush the current block
                }
            }
            // Insert the string window[strstart .. strstart + 2] in the dictionary, and set hash_head to the head
            // of the hash chain:
            let mut hash_head = 0u32;
            if self.lookahead >= MIN_MATCH as u32 {
                hash_head = self.insert_string(self.strstart);
            }
            // Find the longest match, discarding those <= prev_length.
            self.prev_length = self.match_length;
            self.prev_match = self.match_start;
            self.match_length = MIN_MATCH as u32 - 1;
            if hash_head != 0
                && self.prev_length < self.max_lazy_match
                && self.strstart.wrapping_sub(hash_head) <= max_dist
            {
                self.match_length = self.longest_match(hash_head);
                // longest_match() sets match_start
                if self.match_length <= 5
                    && (self.strategy == Z_FILTERED
                        || (self.match_length == MIN_MATCH as u32
                            && self.strstart.wrapping_sub(self.match_start) > TOO_FAR))
                {
                    // If prev_match is also MIN_MATCH, match_start is garbage but we will ignore the current match
                    // anyway.
                    self.match_length = MIN_MATCH as u32 - 1;
                }
            }
            // If there was a match at the previous step and the current match is not better, output the previous
            // match:
            if self.prev_length >= MIN_MATCH as u32 && self.match_length <= self.prev_length {
                // Do not insert strings in hash table beyond this.
                let max_insert = self
                    .strstart
                    .wrapping_add(self.lookahead)
                    .wrapping_sub(MIN_MATCH as u32);
                let bflush = self.tally_dist(
                    self.strstart.wrapping_sub(1).wrapping_sub(self.prev_match),
                    self.prev_length - MIN_MATCH as u32,
                );
                // Insert in hash table all strings up to the end of the match. strstart - 1 and strstart are
                // already inserted. If there is not enough lookahead, the last two strings are not inserted in
                // the hash table.
                self.lookahead -= self.prev_length - 1;
                self.prev_length -= 2;
                loop {
                    self.strstart += 1;
                    if self.strstart <= max_insert {
                        self.insert_string(self.strstart);
                    }
                    self.prev_length -= 1;
                    if self.prev_length == 0 {
                        break;
                    }
                }
                self.match_available = 0;
                self.match_length = MIN_MATCH as u32 - 1;
                self.strstart += 1;
                if bflush {
                    self.flush_block_only(io, 0);
                    if io.avail_out() == 0 {
                        return BlockState::NeedMore;
                    }
                }
            } else if self.match_available != 0 {
                // If there was no match at the previous position, output a single literal. If there was a match
                // but the current match is longer, truncate the previous match to a single literal.
                let bflush = self.tally_lit(self.window[self.strstart as usize - 1]);
                if bflush {
                    self.flush_block_only(io, 0);
                }
                self.strstart += 1;
                self.lookahead -= 1;
                if io.avail_out() == 0 {
                    return BlockState::NeedMore;
                }
            } else {
                // There is no previous match to compare with, wait for the next step to decide.
                self.match_available = 1;
                self.strstart += 1;
                self.lookahead -= 1;
            }
        }
        if self.match_available != 0 {
            self.tally_lit(self.window[self.strstart as usize - 1]);
            self.match_available = 0;
        }
        self.insert = if self.strstart < MIN_MATCH as u32 - 1 {
            self.strstart
        } else {
            MIN_MATCH as u32 - 1
        };
        if flush == Z_FINISH {
            self.flush_block_only(io, 1);
            if io.avail_out() == 0 {
                return BlockState::FinishStarted;
            }
            return BlockState::FinishDone;
        }
        if self.sym_next != 0 {
            self.flush_block_only(io, 0);
            if io.avail_out() == 0 {
                return BlockState::NeedMore;
            }
        }
        BlockState::BlockDone
    }

    // C: deflate.c:deflate_rle
    fn deflate_rle(&mut self, io: &mut Io, flush: i32) -> BlockState {
        loop {
            // Make sure that we always have enough lookahead, except at the end of the input file. We need
            // MAX_MATCH bytes for the longest run, plus one for the unrolled loop.
            if self.lookahead <= MAX_MATCH as u32 {
                self.fill_window(io);
                if self.lookahead <= MAX_MATCH as u32 && flush == Z_NO_FLUSH {
                    return BlockState::NeedMore;
                }
                if self.lookahead == 0 {
                    break; // flush the current block
                }
            }
            // See how many times the previous byte repeats
            self.match_length = 0;
            if self.lookahead >= MIN_MATCH as u32 && self.strstart > 0 {
                let w = &self.window;
                let mut scan = self.strstart as usize - 1;
                let prev = w[scan];
                scan += 1;
                if prev == w[scan]
                    && {
                        scan += 1;
                        prev == w[scan]
                    }
                    && {
                        scan += 1;
                        prev == w[scan]
                    }
                {
                    let strend = self.strstart as usize + MAX_MATCH;
                    loop {
                        let mut all = true;
                        for _ in 0..8 {
                            scan += 1;
                            if prev != w[scan] {
                                all = false;
                                break;
                            }
                        }
                        if !all || scan >= strend {
                            break;
                        }
                    }
                    self.match_length = (MAX_MATCH - (strend - scan)) as u32;
                    if self.match_length > self.lookahead {
                        self.match_length = self.lookahead;
                    }
                }
            }
            // Emit match if have run of MIN_MATCH or longer, else emit literal
            let bflush;
            if self.match_length >= MIN_MATCH as u32 {
                bflush = self.tally_dist(1, self.match_length - MIN_MATCH as u32);
                self.lookahead -= self.match_length;
                self.strstart += self.match_length;
                self.match_length = 0;
            } else {
                // No match, output a literal byte
                bflush = self.tally_lit(self.window[self.strstart as usize]);
                self.lookahead -= 1;
                self.strstart += 1;
            }
            if bflush {
                self.flush_block_only(io, 0);
                if io.avail_out() == 0 {
                    return BlockState::NeedMore;
                }
            }
        }
        self.insert = 0;
        if flush == Z_FINISH {
            self.flush_block_only(io, 1);
            if io.avail_out() == 0 {
                return BlockState::FinishStarted;
            }
            return BlockState::FinishDone;
        }
        if self.sym_next != 0 {
            self.flush_block_only(io, 0);
            if io.avail_out() == 0 {
                return BlockState::NeedMore;
            }
        }
        BlockState::BlockDone
    }

    // C: deflate.c:deflate_huff
    fn deflate_huff(&mut self, io: &mut Io, flush: i32) -> BlockState {
        loop {
            // Make sure that we have a literal to write.
            if self.lookahead == 0 {
                self.fill_window(io);
                if self.lookahead == 0 {
                    if flush == Z_NO_FLUSH {
                        return BlockState::NeedMore;
                    }
                    break; // flush the current block
                }
            }
            // Output a literal byte
            self.match_length = 0;
            let bflush = self.tally_lit(self.window[self.strstart as usize]);
            self.lookahead -= 1;
            self.strstart += 1;
            if bflush {
                self.flush_block_only(io, 0);
                if io.avail_out() == 0 {
                    return BlockState::NeedMore;
                }
            }
        }
        self.insert = 0;
        if flush == Z_FINISH {
            self.flush_block_only(io, 1);
            if io.avail_out() == 0 {
                return BlockState::FinishStarted;
            }
            return BlockState::FinishDone;
        }
        if self.sym_next != 0 {
            self.flush_block_only(io, 0);
            if io.avail_out() == 0 {
                return BlockState::NeedMore;
            }
        }
        BlockState::BlockDone
    }
}

#[allow(dead_code)]
fn _method_unused(s: &Deflater) -> u8 {
    s.method
}
