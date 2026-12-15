//! LZ4 block compression (`lib/lz4.c`): default/fast, destSize, streaming
//! (fast reset, continue, dictionaries, `LZ4_saveDict`, attached dictionaries).
//!
//! Memory model. The C library keeps raw pointers to the user's previous
//! blocks (the "dictionary"). Here the stream owns a copy of the trailing
//! history bytes. A call to [`Stream::compress_fast_continue`] states whether
//! the new source immediately follows the dictionary in the caller's memory
//! (`contiguous`, C: `dictEnd == source`, the "prefix" mode) or lives
//! elsewhere (the "external dictionary" mode). The produced bytes are the same
//! as the C library's for the same memory layout.
//!
//! DEVIATION: only the 64-bit table types (`byU32`, `byU16`) exist; `byPtr` is
//! 32-bit only in C. The "overlapping input/dictionary space" fix-up of
//! `LZ4_compress_fast_continue` (a ring buffer overwriting its own dictionary)
//! has no equivalent for an owned dictionary and is not modelled.

use std::sync::Arc;

pub const ACCELERATION_DEFAULT: i32 = 1;
pub const ACCELERATION_MAX: i32 = 65537;
pub(crate) const MINMATCH: usize = 4;
pub(crate) const LASTLITERALS: usize = 5;
pub(crate) const MFLIMIT: usize = 12;
const MIN_LENGTH: usize = MFLIMIT + 1;
const LZ4_64K_LIMIT: i32 = 65536 + (MFLIMIT as i32 - 1);
const SKIP_TRIGGER: u32 = 6;
const HASHLOG: u32 = 12;
pub(crate) const HASH_SIZE_U32: usize = 1 << HASHLOG;
const DISTANCE_MAX: u32 = 65535;
const ML_BITS: u32 = 4;
const ML_MASK: u32 = (1 << ML_BITS) - 1;
const RUN_MASK: u32 = (1 << (8 - ML_BITS)) - 1;
/// How many trailing history bytes an owned dictionary retains. A match can
/// reach at most 65536 bytes behind the start of a block.
const KEEP: usize = 65536 + 16;
const KB64: u32 = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum TableType {
    Cleared = 0,
    ByU32 = 2,
    ByU16 = 3,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutDir {
    NotLimited,
    Limited,
    Fill,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DictDir {
    NoDict,
    WithPrefix64k,
    UsingExtDict,
    UsingDictCtx,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DictIssue {
    NoDictIssue,
    DictSmall,
}

/// Scalar state + hash table of `LZ4_stream_t_internal` (without pointers).
#[derive(Clone)]
pub(crate) struct Core {
    hash: Box<[u32; HASH_SIZE_U32]>,
    current_offset: u32,
    table_type: TableType,
    dict_size: u32,
}

impl Core {
    fn new() -> Core {
        Core {
            hash: Box::new([0u32; HASH_SIZE_U32]),
            current_offset: 0,
            table_type: TableType::Cleared,
            dict_size: 0,
        }
    }
    fn zero(&mut self) {
        self.hash.fill(0);
        self.current_offset = 0;
        self.table_type = TableType::Cleared;
        self.dict_size = 0;
    }
}

/// `LZ4_stream_t`.
#[derive(Clone)]
pub struct Stream {
    core: Core,
    /// trailing bytes of the dictionary (`dictionary .. dictionary + dictSize`)
    dict: Vec<u8>,
    dict_ctx: Option<Arc<Stream>>,
}

impl Default for Stream {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn rd32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
#[inline]
fn rd64(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes([
        b[i],
        b[i + 1],
        b[i + 2],
        b[i + 3],
        b[i + 4],
        b[i + 5],
        b[i + 6],
        b[i + 7],
    ])
}

#[inline]
fn hash4(seq: u32, tt: TableType) -> u32 {
    if tt == TableType::ByU16 {
        seq.wrapping_mul(2_654_435_761) >> (32 - (HASHLOG + 1))
    } else {
        seq.wrapping_mul(2_654_435_761) >> (32 - HASHLOG)
    }
}

#[inline]
fn hash5(seq: u64, tt: TableType) -> u32 {
    let hash_log = if tt == TableType::ByU16 {
        HASHLOG + 1
    } else {
        HASHLOG
    };
    const PRIME5BYTES: u64 = 889_523_592_379;
    (((seq << 24).wrapping_mul(PRIME5BYTES)) >> (64 - hash_log)) as u32
}

/// `LZ4_hashPosition` for the bytes of `b` starting at `p`.
#[inline]
fn hash_position(b: &[u8], p: usize, tt: TableType) -> u32 {
    if tt != TableType::ByU16 {
        hash5(rd64(b, p), tt)
    } else {
        hash4(rd32(b, p), tt)
    }
}

#[inline]
fn get_index_on_hash(hash: &[u32; HASH_SIZE_U32], h: u32, tt: TableType) -> u32 {
    if tt == TableType::ByU32 {
        hash[h as usize]
    } else {
        let w = hash[(h >> 1) as usize];
        if h & 1 == 1 {
            w >> 16
        } else {
            w & 0xFFFF
        }
    }
}

#[inline]
fn put_index_on_hash(hash: &mut [u32; HASH_SIZE_U32], idx: u32, h: u32, tt: TableType) {
    if tt == TableType::ByU32 {
        hash[h as usize] = idx;
    } else {
        let w = &mut hash[(h >> 1) as usize];
        if h & 1 == 1 {
            *w = (*w & 0x0000_FFFF) | ((idx & 0xFFFF) << 16);
        } else {
            *w = (*w & 0xFFFF_0000) | (idx & 0xFFFF);
        }
    }
}

#[inline]
fn clear_hash(hash: &mut [u32; HASH_SIZE_U32], h: u32, tt: TableType) {
    put_index_on_hash(hash, 0, h, tt);
}

/// Two-segment view of memory: the dictionary ends exactly where `src` begins
/// (logical index `start`).
struct Win<'a> {
    dict: &'a [u8],
    src: &'a [u8],
    start: i64,
}

impl Win<'_> {
    #[inline]
    fn b(&self, idx: i64) -> u8 {
        if idx >= self.start {
            self.src[(idx - self.start) as usize]
        } else {
            self.dict[self.dict.len() - (self.start - idx) as usize]
        }
    }
    #[inline]
    fn r32(&self, idx: i64) -> u32 {
        if idx >= self.start {
            rd32(self.src, (idx - self.start) as usize)
        } else if idx + 4 <= self.start {
            rd32(self.dict, self.dict.len() - (self.start - idx) as usize)
        } else {
            u32::from_le_bytes([
                self.b(idx),
                self.b(idx + 1),
                self.b(idx + 2),
                self.b(idx + 3),
            ])
        }
    }
    /// `LZ4_count`: bytes equal between `src[ip..limit]` and the window from
    /// logical index `m` (crossing from the dictionary into `src` as needed).
    fn count(&self, ip: usize, m: i64, limit: usize) -> usize {
        let mut n = 0usize;
        let mut ip = ip;
        let mut m = m;
        while ip < limit && m < self.start {
            if self.src[ip] != self.b(m) {
                return n;
            }
            n += 1;
            ip += 1;
            m += 1;
        }
        if ip >= limit {
            return n;
        }
        let ms = (m - self.start) as usize;
        n + count_src(self.src, ip, ms, limit)
    }
}

/// Number of equal bytes of `b[ip..limit]` vs `b[m..]` (m < ip), at most
/// `limit - ip`.
fn count_src(b: &[u8], mut ip: usize, mut m: usize, limit: usize) -> usize {
    let start = ip;
    while ip + 8 <= limit {
        let diff = rd64(b, m) ^ rd64(b, ip);
        if diff != 0 {
            return ip - start + (diff.trailing_zeros() >> 3) as usize;
        }
        ip += 8;
        m += 8;
    }
    if ip + 4 <= limit && rd32(b, m) == rd32(b, ip) {
        ip += 4;
        m += 4;
    }
    if ip + 2 <= limit && b[m] == b[ip] && b[m + 1] == b[ip + 1] {
        ip += 2;
        m += 2;
    }
    if ip < limit && b[m] == b[ip] {
        ip += 1;
    }
    ip - start
}

/// C: lib/lz4.c LZ4_prepareTable
fn prepare_table(
    core: &mut Core,
    dict: &mut Vec<u8>,
    dict_ctx: &mut Option<Arc<Stream>>,
    input_size: i32,
    tt: TableType,
) {
    if core.table_type != TableType::Cleared
        && (core.table_type != tt
            || (tt == TableType::ByU16
                && core.current_offset.wrapping_add(input_size as u32) >= 0xFFFF)
            || (tt == TableType::ByU32 && core.current_offset > (1u32 << 30))
            || input_size >= 4096)
    {
        core.hash.fill(0);
        core.current_offset = 0;
        core.table_type = TableType::Cleared;
    }
    if core.current_offset != 0 && tt == TableType::ByU32 {
        core.current_offset = core.current_offset.wrapping_add(KB64);
    }
    *dict_ctx = None;
    dict.clear();
    core.dict_size = 0;
}

/// C: lib/lz4.c LZ4_compress_generic_validated (instantiated per directive).
#[allow(clippy::too_many_arguments)]
fn compress_generic_validated(
    core: &mut Core,
    dict: &[u8],
    dict_ctx: Option<&Stream>,
    src: &[u8],
    dst: &mut [u8],
    input_consumed: &mut i32,
    max_output_size: i32,
    od: OutDir,
    tt: TableType,
    dd: DictDir,
    di: DictIssue,
    acceleration: i32,
) -> i32 {
    let input_size = src.len();
    let start_index: u32 = core.current_offset;
    let start = start_index as i64;

    let using_ctx = dd == DictDir::UsingDictCtx;
    let (dict_bytes, dict_size): (&[u8], u32) = if using_ctx {
        match dict_ctx {
            Some(c) => (&c.dict[..], c.core.dict_size),
            None => (&[], 0),
        }
    } else {
        (dict, core.dict_size)
    };
    let dict_delta: u32 = match (using_ctx, dict_ctx) {
        (true, Some(c)) => start_index.wrapping_sub(c.core.current_offset),
        _ => 0,
    };
    let maybe_ext_mem = dd == DictDir::UsingExtDict || using_ctx;
    let prefix_idx_limit = start_index.wrapping_sub(dict_size);
    let win = Win {
        dict: dict_bytes,
        src,
        start,
    };
    // logical start of the dictionary
    let dictionary_low: i64 = start - dict_size as i64;

    let iend = input_size;
    let mflimit_plus_one: isize = iend as isize - MFLIMIT as isize + 1;
    let matchlimit: isize = iend as isize - LASTLITERALS as isize;

    let olimit = max_output_size as isize;
    let mut op: usize = 0;
    let mut ip: usize = 0;
    let mut anchor: usize = 0;

    if od == OutDir::Fill && max_output_size < 1 {
        return 0;
    }
    if tt == TableType::ByU16 && input_size as i32 >= LZ4_64K_LIMIT {
        return 0;
    }

    let mut low: i64 = start
        - if dd == DictDir::WithPrefix64k {
            dict_size as i64
        } else {
            0
        };

    // Update context state
    if using_ctx {
        core.dict_size = input_size as u32;
    } else {
        core.dict_size = core.dict_size.wrapping_add(input_size as u32);
    }
    core.current_offset = core.current_offset.wrapping_add(input_size as u32);
    core.table_type = tt;

    'last: {
        if input_size < MIN_LENGTH {
            break 'last;
        }

        // First byte
        {
            let h = hash_position(src, ip, tt);
            put_index_on_hash(&mut core.hash, start_index.wrapping_add(ip as u32), h, tt);
        }
        ip += 1;
        let mut forward_h = hash_position(src, ip, tt);

        // Main loop
        loop {
            let mut m: i64;
            let token: usize;

            // Find a match
            {
                let mut forward_ip = ip;
                let mut step: i32 = 1;
                let mut search_match_nb: i32 = acceleration << SKIP_TRIGGER;
                loop {
                    let h = forward_h;
                    let current: u32 = start_index.wrapping_add(forward_ip as u32);
                    let mut match_index = get_index_on_hash(&core.hash, h, tt);
                    ip = forward_ip;
                    forward_ip = (forward_ip as isize + step as isize) as usize;
                    step = search_match_nb >> SKIP_TRIGGER;
                    search_match_nb += 1;

                    if forward_ip as isize > mflimit_plus_one {
                        break 'last;
                    }

                    if using_ctx {
                        if match_index < start_index {
                            let c = dict_ctx.unwrap();
                            match_index = get_index_on_hash(&c.core.hash, h, TableType::ByU32);
                            match_index = match_index.wrapping_add(dict_delta);
                            m = match_index as i64;
                            low = dictionary_low;
                        } else {
                            m = match_index as i64;
                            low = start;
                        }
                    } else if dd == DictDir::UsingExtDict {
                        if match_index < start_index {
                            m = match_index as i64;
                            low = dictionary_low;
                        } else {
                            m = match_index as i64;
                            low = start;
                        }
                    } else {
                        m = match_index as i64;
                    }
                    forward_h = hash_position(src, forward_ip, tt);
                    put_index_on_hash(&mut core.hash, current, h, tt);

                    if di == DictIssue::DictSmall && match_index < prefix_idx_limit {
                        continue;
                    }
                    if match_index.wrapping_add(DISTANCE_MAX) < current && tt != TableType::ByU16 {
                        continue;
                    }
                    if win.r32(m) == rd32(src, ip) {
                        break;
                    }
                }
            }

            // Catch up
            let filled_ip = ip;
            while ip > anchor && m > low && src[ip - 1] == win.b(m - 1) {
                ip -= 1;
                m -= 1;
            }

            // Encode literals
            {
                let lit_length = ip - anchor;
                token = op;
                op += 1;
                if od == OutDir::Limited
                    && (op + lit_length + (2 + 1 + LASTLITERALS) + lit_length / 255) as isize
                        > olimit
                {
                    return 0;
                }
                if od == OutDir::Fill
                    && (op + (lit_length + 240) / 255 + lit_length + 2 + 1 + MFLIMIT - MINMATCH)
                        as isize
                        > olimit
                {
                    op -= 1;
                    break 'last;
                }
                if lit_length as u32 >= RUN_MASK {
                    let mut len = (lit_length as u32 - RUN_MASK) as i32;
                    dst[token] = (RUN_MASK << ML_BITS) as u8;
                    while len >= 255 {
                        dst[op] = 255;
                        op += 1;
                        len -= 255;
                    }
                    dst[op] = len as u8;
                    op += 1;
                } else {
                    dst[token] = (lit_length as u8) << ML_BITS;
                }
                dst[op..op + lit_length].copy_from_slice(&src[anchor..anchor + lit_length]);
                op += lit_length;
            }

            // _next_match
            let mut token = token;
            loop {
                if od == OutDir::Fill && (op + 2 + 1 + MFLIMIT - MINMATCH) as isize > olimit {
                    op = token;
                    break 'last;
                }

                // Encode offset
                let offset = (start + ip as i64 - m) as u32;
                dst[op] = offset as u8;
                dst[op + 1] = (offset >> 8) as u8;
                op += 2;

                // Encode match length
                {
                    let mut match_code: u32;
                    let in_ext_dict = maybe_ext_mem && low == dictionary_low && m < start;
                    if in_ext_dict {
                        let mut limit = ip as isize + (start - m) as isize;
                        if limit > matchlimit {
                            limit = matchlimit;
                        }
                        let limit_u = limit as usize;
                        match_code = win.count(ip + MINMATCH, m + MINMATCH as i64, limit_u) as u32;
                        ip += match_code as usize + MINMATCH;
                        if ip == limit_u {
                            let more = count_src(src, limit_u, 0, matchlimit as usize);
                            match_code += more as u32;
                            ip += more;
                        }
                    } else {
                        match_code =
                            win.count(ip + MINMATCH, m + MINMATCH as i64, matchlimit as usize)
                                as u32;
                        ip += match_code as usize + MINMATCH;
                    }

                    if od != OutDir::NotLimited
                        && (op as isize
                            + (1 + LASTLITERALS) as isize
                            + ((match_code as isize) + 240) / 255)
                            > olimit
                    {
                        if od == OutDir::Fill {
                            let new_match_code: u32 = (15u32 - 1).wrapping_add(
                                ((olimit - op as isize) as u32)
                                    .wrapping_sub(1)
                                    .wrapping_sub(LASTLITERALS as u32)
                                    .wrapping_mul(255),
                            );
                            ip =
                                ip.wrapping_sub((match_code.wrapping_sub(new_match_code)) as usize);
                            match_code = new_match_code;
                            if ip <= filled_ip {
                                let mut ptr = ip;
                                while ptr <= filled_ip {
                                    let h = hash_position(src, ptr, tt);
                                    clear_hash(&mut core.hash, h, tt);
                                    ptr += 1;
                                }
                            }
                        } else {
                            return 0;
                        }
                    }
                    if match_code >= ML_MASK {
                        dst[token] = dst[token].wrapping_add(ML_MASK as u8);
                        match_code -= ML_MASK;
                        let n255 = (match_code / 255) as usize;
                        for k in 0..n255 {
                            dst[op + k] = 255;
                        }
                        op += n255;
                        dst[op] = (match_code % 255) as u8;
                        op += 1;
                    } else {
                        dst[token] = dst[token].wrapping_add(match_code as u8);
                    }
                }

                anchor = ip;

                // Test end of chunk
                if ip as isize >= mflimit_plus_one {
                    break 'last;
                }

                // Fill table
                {
                    let h = hash_position(src, ip - 2, tt);
                    put_index_on_hash(
                        &mut core.hash,
                        start_index.wrapping_add((ip - 2) as u32),
                        h,
                        tt,
                    );
                }

                // Test next position
                {
                    let h = hash_position(src, ip, tt);
                    let current: u32 = start_index.wrapping_add(ip as u32);
                    let match_index = get_index_on_hash(&core.hash, h, tt);
                    let mi: u32;
                    if using_ctx {
                        if match_index < start_index {
                            let c = dict_ctx.unwrap();
                            mi = get_index_on_hash(&c.core.hash, h, TableType::ByU32)
                                .wrapping_add(dict_delta);
                            low = dictionary_low;
                        } else {
                            mi = match_index;
                            low = start;
                        }
                    } else if dd == DictDir::UsingExtDict {
                        mi = match_index;
                        low = if match_index < start_index {
                            dictionary_low
                        } else {
                            start
                        };
                    } else {
                        mi = match_index;
                    }
                    let mm = mi as i64;
                    put_index_on_hash(&mut core.hash, current, h, tt);
                    if (di != DictIssue::DictSmall || mi >= prefix_idx_limit)
                        && (tt == TableType::ByU16 || mi.wrapping_add(DISTANCE_MAX) >= current)
                        && win.r32(mm) == rd32(src, ip)
                    {
                        token = op;
                        op += 1;
                        dst[token] = 0;
                        m = mm;
                        continue;
                    }
                }

                // Prepare next loop
                ip += 1;
                forward_h = hash_position(src, ip, tt);
                break;
            }
        }
    }

    // _last_literals
    let mut last_run = iend - anchor;
    if od != OutDir::NotLimited
        && (op + last_run + 1 + ((last_run + 255 - RUN_MASK as usize) / 255)) as isize > olimit
    {
        if od == OutDir::Fill {
            last_run = (olimit as usize).wrapping_sub(op).wrapping_sub(1);
            last_run -= (last_run + 256 - RUN_MASK as usize) / 256;
        } else {
            return 0;
        }
    }
    if last_run >= RUN_MASK as usize {
        let mut acc = last_run - RUN_MASK as usize;
        dst[op] = (RUN_MASK << ML_BITS) as u8;
        op += 1;
        while acc >= 255 {
            dst[op] = 255;
            op += 1;
            acc -= 255;
        }
        dst[op] = acc as u8;
        op += 1;
    } else {
        dst[op] = (last_run as u8) << ML_BITS;
        op += 1;
    }
    dst[op..op + last_run].copy_from_slice(&src[anchor..anchor + last_run]);
    ip = anchor + last_run;
    op += last_run;

    if od == OutDir::Fill {
        *input_consumed = ip as i32;
    }
    op as i32
}

/// C: lib/lz4.c LZ4_compress_generic
#[allow(clippy::too_many_arguments)]
fn compress_generic(
    core: &mut Core,
    dict: &[u8],
    dict_ctx: Option<&Stream>,
    src: &[u8],
    dst: &mut [u8],
    input_consumed: &mut i32,
    dst_capacity: i32,
    od: OutDir,
    tt: TableType,
    dd: DictDir,
    di: DictIssue,
    acceleration: i32,
) -> i32 {
    if src.len() > crate::MAX_INPUT_SIZE as usize {
        return 0;
    }
    if src.is_empty() {
        if (od != OutDir::NotLimited && dst_capacity <= 0) || dst.is_empty() {
            return 0;
        }
        dst[0] = 0;
        if od == OutDir::Fill {
            *input_consumed = 0;
        }
        return 1;
    }
    compress_generic_validated(
        core,
        dict,
        dict_ctx,
        src,
        dst,
        input_consumed,
        dst_capacity,
        od,
        tt,
        dd,
        di,
        acceleration,
    )
}

#[inline]
fn clamp_accel(a: i32) -> i32 {
    let a = if a < 1 { ACCELERATION_DEFAULT } else { a };
    if a > ACCELERATION_MAX {
        ACCELERATION_MAX
    } else {
        a
    }
}

#[inline]
fn cap(dst: &[u8]) -> i32 {
    if dst.len() > i32::MAX as usize {
        i32::MAX
    } else {
        dst.len() as i32
    }
}

/// `LZ4_compress_fast_extState` on a fresh state (what `LZ4_compress_fast` does).
// C: lib/lz4.c:1346 LZ4_compress_fast_extState
fn fast_ext_state(core: &mut Core, src: &[u8], dst: &mut [u8], acceleration: i32) -> i32 {
    let max_out = cap(dst);
    let acceleration = clamp_accel(acceleration);
    let mut ic = 0;
    let input_size = src.len() as i32;
    if max_out >= crate::compress_bound(input_size) {
        if input_size < LZ4_64K_LIMIT {
            compress_generic(
                core,
                &[],
                None,
                src,
                dst,
                &mut ic,
                0,
                OutDir::NotLimited,
                TableType::ByU16,
                DictDir::NoDict,
                DictIssue::NoDictIssue,
                acceleration,
            )
        } else {
            compress_generic(
                core,
                &[],
                None,
                src,
                dst,
                &mut ic,
                0,
                OutDir::NotLimited,
                TableType::ByU32,
                DictDir::NoDict,
                DictIssue::NoDictIssue,
                acceleration,
            )
        }
    } else if input_size < LZ4_64K_LIMIT {
        compress_generic(
            core,
            &[],
            None,
            src,
            dst,
            &mut ic,
            max_out,
            OutDir::Limited,
            TableType::ByU16,
            DictDir::NoDict,
            DictIssue::NoDictIssue,
            acceleration,
        )
    } else {
        compress_generic(
            core,
            &[],
            None,
            src,
            dst,
            &mut ic,
            max_out,
            OutDir::Limited,
            TableType::ByU32,
            DictDir::NoDict,
            DictIssue::NoDictIssue,
            acceleration,
        )
    }
}

/// `LZ4_compress_fast`. `dst.len()` is `maxOutputSize`. Returns the compressed
/// size, or 0 when the data does not fit / on error.
// C: lib/lz4.c:1416 LZ4_compress_fast
pub fn compress_fast(src: &[u8], dst: &mut [u8], acceleration: i32) -> i32 {
    let mut core = Core::new();
    fast_ext_state(&mut core, src, dst, acceleration)
}

/// `LZ4_compress_default`.
// C: lib/lz4.c:1435 LZ4_compress_default
pub fn compress_default(src: &[u8], dst: &mut [u8]) -> i32 {
    compress_fast(src, dst, 1)
}

/// `LZ4_compress_destSize`: compress as much of `src` as fits in `dst`.
/// On return `*src_size` is the number of source bytes consumed.
// C: lib/lz4.c:1461 LZ4_compress_destSize
pub fn compress_dest_size(src: &[u8], dst: &mut [u8], src_size: &mut i32) -> i32 {
    let mut core = Core::new();
    let target = cap(dst);
    let n = (*src_size).clamp(0, src.len().min(i32::MAX as usize) as i32);
    let s = &src[..n as usize];
    // The C reads *srcSizePtr as the input size.
    if target >= crate::compress_bound(n) {
        let r = fast_ext_state(&mut core, s, &mut dst[..target as usize], 1);
        // LZ4_compress_fast_extState does not update *srcSizePtr.
        return r;
    }
    let mut consumed = *src_size;
    let r = if n < LZ4_64K_LIMIT {
        compress_generic(
            &mut core,
            &[],
            None,
            s,
            dst,
            &mut consumed,
            target,
            OutDir::Fill,
            TableType::ByU16,
            DictDir::NoDict,
            DictIssue::NoDictIssue,
            1,
        )
    } else {
        compress_generic(
            &mut core,
            &[],
            None,
            s,
            dst,
            &mut consumed,
            target,
            OutDir::Fill,
            TableType::ByU32,
            DictDir::NoDict,
            DictIssue::NoDictIssue,
            1,
        )
    };
    *src_size = consumed;
    r
}

impl Stream {
    /// `LZ4_createStream` / `LZ4_initStream`.
    pub fn new() -> Stream {
        Stream {
            core: Core::new(),
            dict: Vec::new(),
            dict_ctx: None,
        }
    }

    /// `LZ4_resetStream` (full clear).
    // C: lib/lz4.c:1519 LZ4_resetStream
    pub fn reset(&mut self) {
        self.core.zero();
        self.dict.clear();
        self.dict_ctx = None;
    }

    /// `LZ4_resetStream_fast`.
    // C: lib/lz4.c:1525 LZ4_resetStream_fast
    pub fn reset_fast(&mut self) {
        prepare_table(
            &mut self.core,
            &mut self.dict,
            &mut self.dict_ctx,
            0,
            TableType::ByU32,
        );
    }

    /// `LZ4_compress_fast_extState_fastReset`.
    // C: lib/lz4.c:1378 LZ4_compress_fast_extState_fastReset
    pub fn compress_fast_ext_state_fast_reset(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        acceleration: i32,
    ) -> i32 {
        let acceleration = clamp_accel(acceleration);
        let dst_capacity = cap(dst);
        let src_size = src.len() as i32;
        let mut ic = 0;
        let limited = dst_capacity < crate::compress_bound(src_size);
        let od = if limited {
            OutDir::Limited
        } else {
            OutDir::NotLimited
        };
        let cap_arg = if limited { dst_capacity } else { 0 };
        if src_size < LZ4_64K_LIMIT {
            let tt = TableType::ByU16;
            prepare_table(
                &mut self.core,
                &mut self.dict,
                &mut self.dict_ctx,
                src_size,
                tt,
            );
            let di = if self.core.current_offset != 0 {
                DictIssue::DictSmall
            } else {
                DictIssue::NoDictIssue
            };
            compress_generic(
                &mut self.core,
                &[],
                None,
                src,
                dst,
                &mut ic,
                cap_arg,
                od,
                tt,
                DictDir::NoDict,
                di,
                acceleration,
            )
        } else {
            let tt = TableType::ByU32;
            prepare_table(
                &mut self.core,
                &mut self.dict,
                &mut self.dict_ctx,
                src_size,
                tt,
            );
            compress_generic(
                &mut self.core,
                &[],
                None,
                src,
                dst,
                &mut ic,
                cap_arg,
                od,
                tt,
                DictDir::NoDict,
                DictIssue::NoDictIssue,
                acceleration,
            )
        }
    }

    /// `LZ4_loadDict`. Returns the dictionary size actually loaded.
    // C: lib/lz4.c:1541 LZ4_loadDict
    pub fn load_dict(&mut self, dictionary: &[u8]) -> i32 {
        let tt = TableType::ByU32;
        self.reset();
        self.core.current_offset = self.core.current_offset.wrapping_add(KB64);
        if dictionary.len() < 8 {
            return 0;
        }
        let mut p = 0usize;
        let dict_end = dictionary.len();
        if dict_end - p > KB64 as usize {
            p = dict_end - KB64 as usize;
        }
        // base = dictEnd - currentOffset  =>  index(x) = currentOffset - (dictEnd - x)
        let cur = self.core.current_offset;
        self.dict = dictionary[p..].to_vec();
        self.core.dict_size = (dict_end - p) as u32;
        self.core.table_type = tt;
        while p + 8 <= dict_end {
            let h = hash_position(dictionary, p, tt);
            let idx = cur.wrapping_sub((dict_end - p) as u32);
            put_index_on_hash(&mut self.core.hash, idx, h, tt);
            p += 3;
        }
        self.core.dict_size as i32
    }

    /// `LZ4_attach_dictionary`. `dictionary_stream` must not be changed while attached.
    // C: lib/lz4.c:1583 LZ4_attach_dictionary
    pub fn attach_dictionary(&mut self, dictionary_stream: Option<Arc<Stream>>) {
        let mut ctx = dictionary_stream;
        if ctx.is_some() {
            if self.core.current_offset == 0 {
                self.core.current_offset = KB64;
            }
            if ctx.as_ref().is_some_and(|c| c.core.dict_size == 0) {
                ctx = None;
            }
        }
        self.dict_ctx = ctx;
    }

    // C: lib/lz4.c:1612 LZ4_renormDictT
    fn renorm_dict_t(&mut self, next_size: i32) {
        if self.core.current_offset.wrapping_add(next_size as u32) > 0x8000_0000 {
            let delta = self.core.current_offset.wrapping_sub(KB64);
            for e in self.core.hash.iter_mut() {
                if *e < delta {
                    *e = 0;
                } else {
                    *e -= delta;
                }
            }
            self.core.current_offset = KB64;
            if self.core.dict_size > KB64 {
                self.core.dict_size = KB64;
            }
            self.trim_dict_to(self.core.dict_size as usize);
        }
    }

    /// keep only the last `n` bytes of the stored dictionary
    fn trim_dict_to(&mut self, n: usize) {
        if self.dict.len() > n {
            let cut = self.dict.len() - n;
            self.dict.drain(..cut);
        }
    }

    fn push_history(&mut self, bytes: &[u8]) {
        if bytes.len() >= KEEP {
            self.dict.clear();
            self.dict.extend_from_slice(&bytes[bytes.len() - KEEP..]);
        } else {
            self.dict.extend_from_slice(bytes);
            if self.dict.len() > KEEP {
                let cut = self.dict.len() - KEEP;
                self.dict.drain(..cut);
            }
        }
    }

    /// `LZ4_compress_fast_continue`.
    ///
    /// `contiguous` states that `src` directly follows the dictionary bytes in
    /// the caller's memory (C: `dictEnd == source`, prefix mode). It is
    /// ignored when the dictionary is empty (C: `dictEnd == NULL`).
    // C: lib/lz4.c:1632 LZ4_compress_fast_continue
    pub fn compress_fast_continue(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        acceleration: i32,
        contiguous: bool,
    ) -> i32 {
        let tt = TableType::ByU32;
        let input_size = src.len() as i32;
        let max_out = cap(dst);
        let mut dict_end_is_source = self.core.dict_size != 0 && contiguous;

        self.renorm_dict_t(input_size);
        let acceleration = clamp_accel(acceleration);

        // invalidate tiny dictionaries
        if self.core.dict_size < 4
            && !dict_end_is_source
            && input_size > 0
            && self.dict_ctx.is_none()
        {
            self.core.dict_size = 0;
            self.dict.clear();
            dict_end_is_source = true;
        }

        let mut ic = 0;
        if dict_end_is_source {
            let di = if self.core.dict_size < KB64 && self.core.dict_size < self.core.current_offset
            {
                DictIssue::DictSmall
            } else {
                DictIssue::NoDictIssue
            };
            let r = compress_generic(
                &mut self.core,
                &self.dict,
                None,
                src,
                dst,
                &mut ic,
                max_out,
                OutDir::Limited,
                tt,
                DictDir::WithPrefix64k,
                di,
                acceleration,
            );
            // dictionary = dictionary .. source + inputSize (dictSize was advanced by the generic)
            self.push_history(src);
            return r;
        }

        // external dictionary mode
        let r;
        if let Some(ctx) = self.dict_ctx.clone() {
            if input_size > 4096 {
                // copy the dictionary's tables into the active context
                self.core = ctx.core.clone();
                self.dict = ctx.dict.clone();
                self.dict_ctx = ctx.dict_ctx.clone();
                r = compress_generic(
                    &mut self.core,
                    &self.dict,
                    None,
                    src,
                    dst,
                    &mut ic,
                    max_out,
                    OutDir::Limited,
                    tt,
                    DictDir::UsingExtDict,
                    DictIssue::NoDictIssue,
                    acceleration,
                );
            } else {
                r = compress_generic(
                    &mut self.core,
                    &[],
                    Some(&ctx),
                    src,
                    dst,
                    &mut ic,
                    max_out,
                    OutDir::Limited,
                    tt,
                    DictDir::UsingDictCtx,
                    DictIssue::NoDictIssue,
                    acceleration,
                );
                self.dict_ctx = None;
            }
        } else {
            let di = if self.core.dict_size < KB64 && self.core.dict_size < self.core.current_offset
            {
                DictIssue::DictSmall
            } else {
                DictIssue::NoDictIssue
            };
            r = compress_generic(
                &mut self.core,
                &self.dict,
                None,
                src,
                dst,
                &mut ic,
                max_out,
                OutDir::Limited,
                tt,
                DictDir::UsingExtDict,
                di,
                acceleration,
            );
        }
        self.dict.clear();
        self.push_history(src);
        self.core.dict_size = input_size as u32;
        r
    }

    /// `LZ4_compress_forceExtDict` (hidden test function in C).
    // C: lib/lz4.c:1712 LZ4_compress_forceExtDict
    pub fn compress_force_ext_dict(&mut self, src: &[u8], dst: &mut [u8]) -> i32 {
        let srcsize = src.len() as i32;
        self.renorm_dict_t(srcsize);
        let mut ic = 0;
        let di = if self.core.dict_size < KB64 && self.core.dict_size < self.core.current_offset {
            DictIssue::DictSmall
        } else {
            DictIssue::NoDictIssue
        };
        let r = compress_generic(
            &mut self.core,
            &self.dict,
            None,
            src,
            dst,
            &mut ic,
            0,
            OutDir::NotLimited,
            TableType::ByU32,
            DictDir::UsingExtDict,
            di,
            1,
        );
        self.dict.clear();
        self.push_history(src);
        self.core.dict_size = srcsize as u32;
        r
    }

    /// `LZ4_saveDict`: copy the last `dict_size` bytes of history into
    /// `safe_buffer` and keep that as the dictionary. Returns the saved size.
    // C: lib/lz4.c:1739 LZ4_saveDict
    pub fn save_dict(&mut self, safe_buffer: &mut [u8], dict_size: i32) -> i32 {
        let mut dict_size = dict_size;
        if (dict_size as u32) > KB64 {
            dict_size = KB64 as i32;
        }
        if (dict_size as u32) > self.core.dict_size {
            dict_size = self.core.dict_size as i32;
        }
        let n = dict_size as usize;
        if n > 0 {
            let from = self.dict.len() - n;
            safe_buffer[..n].copy_from_slice(&self.dict[from..]);
        }
        self.dict.clear();
        self.dict.extend_from_slice(&safe_buffer[..n]);
        self.core.dict_size = n as u32;
        dict_size
    }

    /// Current dictionary size (`dictSize`).
    pub fn dict_size(&self) -> u32 {
        self.core.dict_size
    }

    /// Current stream offset (`currentOffset`), exposed for tests.
    pub fn current_offset(&self) -> u32 {
        self.core.current_offset
    }
}

/// `LZ4_compress_fast_extState` on a caller-owned stream (re-initialised first).
// C: lib/lz4.c:1346 LZ4_compress_fast_extState
pub fn compress_fast_ext_state(
    state: &mut Stream,
    src: &[u8],
    dst: &mut [u8],
    acceleration: i32,
) -> i32 {
    state.reset();
    fast_ext_state(&mut state.core, src, dst, acceleration)
}
