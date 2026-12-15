//! LZ4 block decompression (`lib/lz4.c`): safe, partial, dictionary/prefix
//! variants, the legacy `fast` (unsafe-input) decoder and streaming decode.
//!
//! The decoder is a literal port of `LZ4_decompress_generic` with the 64-bit
//! "fast decode loop" enabled (what an aarch64/x86-64 gcc build of liblz4 uses),
//! because the negative return values encode the input position at which the
//! error was detected and that position depends on which loop saw it.
//!
//! Memory model: output lives in `buf[dst_off..]`; bytes before `dst_off` are
//! the in-buffer prefix (history decoded earlier). An external dictionary is a
//! separate slice. DEVIATION: the C `withPrefix64k` mode may read up to 64 KiB
//! before `dst` even when fewer prefix bytes exist (out-of-bounds in C); here
//! bytes before the start of `buf` read as zero.

const MINMATCH: usize = 4;
const LASTLITERALS: isize = 5;
const MFLIMIT: isize = 12;
const WILDCOPYLENGTH: isize = 8;
const MATCH_SAFEGUARD_DISTANCE: isize = 2 * WILDCOPYLENGTH - MINMATCH as isize;
const FASTLOOP_SAFE_DISTANCE: isize = 64;
const ML_BITS: u32 = 4;
const ML_MASK: u32 = (1 << ML_BITS) - 1;
const RUN_MASK: u32 = (1 << (8 - ML_BITS)) - 1;
const KB64: usize = 64 * 1024;

const INC32TABLE: [usize; 8] = [0, 1, 2, 1, 0, 4, 4, 4];
const DEC64TABLE: [isize; 8] = [0, 0, 0, -1, -4, 1, 2, 3];

/// Dictionary selection for the dictionary-aware entry points.
#[derive(Clone, Copy, Debug)]
pub enum Dict<'a> {
    /// no dictionary
    None,
    /// the last `n` bytes of `buf` before the output position form the dictionary
    /// (C: `dictStart + dictSize == dest`)
    Prefix(usize),
    /// an external dictionary elsewhere in memory
    Ext(&'a [u8]),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DictDir {
    NoDict,
    WithPrefix64k,
    UsingExtDict,
}

/// Byte of the input; reads past the end yield 0 (C reads out of bounds there).
#[inline]
fn sb(src: &[u8], ip: isize) -> u8 {
    if ip >= 0 {
        src.get(ip as usize).copied().unwrap_or(0)
    } else {
        0
    }
}

#[inline]
fn rd_le16(src: &[u8], ip: isize) -> usize {
    sb(src, ip) as usize | ((sb(src, ip + 1) as usize) << 8)
}

/// `read_variable_length`; `None` is `rvl_error`.
#[inline]
fn read_variable_length(
    src: &[u8],
    ip: &mut isize,
    ilimit: isize,
    initial_check: bool,
) -> Option<usize> {
    let mut length: usize = 0;
    if initial_check && *ip >= ilimit {
        return None;
    }
    loop {
        let s = sb(src, *ip) as usize;
        *ip += 1;
        length += s;
        if *ip > ilimit {
            return None;
        }
        if s != 255 {
            break;
        }
    }
    Some(length)
}

/// memmove inside `buf`; source bytes at negative offsets read as zero.
#[inline]
fn mcopy(buf: &mut [u8], dst: isize, srcp: isize, n: usize) {
    if n == 0 {
        return;
    }
    if srcp >= 0 {
        buf.copy_within(srcp as usize..srcp as usize + n, dst as usize);
    } else {
        // (only reachable with an over-long prefix claim)
        let tmp: Vec<u8> = (0..n as isize)
            .map(|k| {
                if srcp + k >= 0 {
                    buf[(srcp + k) as usize]
                } else {
                    0
                }
            })
            .collect();
        buf[dst as usize..dst as usize + n].copy_from_slice(&tmp);
    }
}

#[inline]
fn bget(buf: &[u8], i: isize) -> u8 {
    if i >= 0 {
        buf[i as usize]
    } else {
        0
    }
}

/// `LZ4_wildCopy8`: copies 8-byte chunks, may write up to 7 bytes past `e`.
#[inline]
fn wild_copy8(buf: &mut [u8], d: isize, s: isize, e: isize) {
    let mut d = d;
    let mut s = s;
    loop {
        mcopy(buf, d, s, 8);
        d += 8;
        s += 8;
        if d >= e {
            break;
        }
    }
}

/// `LZ4_wildCopy32`
#[inline]
fn wild_copy32(buf: &mut [u8], d: isize, s: isize, e: isize) {
    let mut d = d;
    let mut s = s;
    loop {
        mcopy(buf, d, s, 16);
        mcopy(buf, d + 16, s + 16, 16);
        d += 32;
        s += 32;
        if d >= e {
            break;
        }
    }
}

/// `LZ4_memcpy_using_offset_base`
fn memcpy_using_offset_base(
    buf: &mut [u8],
    dst_ptr: isize,
    src_ptr: isize,
    dst_end: isize,
    offset: usize,
) {
    let mut dst_ptr = dst_ptr;
    let mut src_ptr = src_ptr;
    if offset < 8 {
        for k in 0..4 {
            buf[(dst_ptr + k) as usize] = 0;
        }
        for k in 0..4 {
            let b = bget(buf, src_ptr + k);
            buf[(dst_ptr + k) as usize] = b;
        }
        src_ptr += INC32TABLE[offset] as isize;
        mcopy(buf, dst_ptr + 4, src_ptr, 4);
        src_ptr -= DEC64TABLE[offset];
        dst_ptr += 8;
    } else {
        mcopy(buf, dst_ptr, src_ptr, 8);
        dst_ptr += 8;
        src_ptr += 8;
    }
    wild_copy8(buf, dst_ptr, src_ptr, dst_end);
}

/// `LZ4_memcpy_using_offset`
fn memcpy_using_offset(
    buf: &mut [u8],
    dst_ptr: isize,
    src_ptr: isize,
    dst_end: isize,
    offset: usize,
) {
    let mut v = [0u8; 8];
    match offset {
        1 => {
            let b = bget(buf, src_ptr);
            v = [b; 8];
        }
        2 => {
            let a = bget(buf, src_ptr);
            let b = bget(buf, src_ptr + 1);
            v = [a, b, a, b, a, b, a, b];
        }
        4 => {
            for k in 0..4 {
                v[k] = bget(buf, src_ptr + k as isize);
                v[k + 4] = v[k];
            }
        }
        _ => {
            memcpy_using_offset_base(buf, dst_ptr, src_ptr, dst_end, offset);
            return;
        }
    }
    let mut d = dst_ptr;
    buf[d as usize..d as usize + 8].copy_from_slice(&v);
    d += 8;
    while d < dst_end {
        buf[d as usize..d as usize + 8].copy_from_slice(&v);
        d += 8;
    }
}

/// `LZ4_decompress_generic` (partial / full, noDict / withPrefix64k / usingExtDict).
// C: lib/lz4.c:1937 LZ4_decompress_generic
#[allow(clippy::too_many_arguments)]
fn decompress_generic(
    src: &[u8],
    buf: &mut [u8],
    dst_off: usize,
    output_size: i32,
    partial_decoding: bool,
    dict: DictDir,
    low_prefix: isize,
    dict_bytes: &[u8],
) -> i32 {
    if output_size < 0 {
        return -1;
    }
    let src_size: i32 = if src.len() > i32::MAX as usize {
        i32::MAX
    } else {
        src.len() as i32
    };
    let mut ip: isize = 0;
    let iend: isize = src_size as isize;
    let dst0: isize = dst_off as isize;
    let mut op: isize = dst0;
    let oend: isize = op + output_size as isize;
    let dict_size = dict_bytes.len();
    let check_offset = dict_size < KB64;

    let shortiend: isize = iend - 14 - 2;
    let shortoend: isize = oend - 14 - 18;

    let mut mt: isize;
    let mut offset: usize;
    let mut token: u32;
    let mut length: usize;
    let mut cpy: isize;

    if output_size == 0 {
        if partial_decoding {
            return 0;
        }
        return if src_size == 1 && src[0] == 0 { 0 } else { -1 };
    }
    if src_size == 0 {
        return -1;
    }

    macro_rules! output_error {
        () => {
            return (-(ip) - 1) as i32
        };
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum St {
        Fast,
        Safe,
        SafeLiteralCopy,
        CopyMatch,
        SafeMatchCopy,
    }

    let mut st = if (oend - op) < FASTLOOP_SAFE_DISTANCE {
        St::Safe
    } else {
        St::Fast
    };
    // initialised on entry to each state that reads them
    token = 0;
    length = 0;
    cpy = 0;
    offset = 0;
    mt = 0;

    loop {
        match st {
            St::Fast => {
                // Fast loop : decode sequences as long as output < oend-FASTLOOP_SAFE_DISTANCE
                token = sb(src, ip) as u32;
                ip += 1;
                length = (token >> ML_BITS) as usize;

                // decode literal length
                if length == RUN_MASK as usize {
                    let addl =
                        match read_variable_length(src, &mut ip, iend - RUN_MASK as isize, true) {
                            Some(a) => a,
                            None => output_error!(),
                        };
                    length += addl;
                    cpy = op + length as isize;
                    if cpy > oend - 32 || ip + length as isize > iend - 32 {
                        st = St::SafeLiteralCopy;
                        continue;
                    }
                    wild_copy32_from_src(buf, op, src, ip, cpy);
                    ip += length as isize;
                    op = cpy;
                } else {
                    cpy = op + length as isize;
                    if ip > iend - (16 + 1) {
                        st = St::SafeLiteralCopy;
                        continue;
                    }
                    buf[op as usize..op as usize + 16]
                        .copy_from_slice(&src[ip as usize..ip as usize + 16]);
                    ip += length as isize;
                    op = cpy;
                }

                // get offset
                offset = rd_le16(src, ip);
                ip += 2;
                mt = op - offset as isize;

                // get matchlength
                length = (token & ML_MASK) as usize;

                if length == ML_MASK as usize {
                    let addl =
                        match read_variable_length(src, &mut ip, iend - LASTLITERALS + 1, false) {
                            Some(a) => a,
                            None => output_error!(),
                        };
                    length += addl;
                    length += MINMATCH;
                    if check_offset && mt + (dict_size as isize) < low_prefix {
                        output_error!();
                    }
                    if op + length as isize >= oend - FASTLOOP_SAFE_DISTANCE {
                        st = St::SafeMatchCopy;
                        continue;
                    }
                } else {
                    length += MINMATCH;
                    if op + length as isize >= oend - FASTLOOP_SAFE_DISTANCE {
                        st = St::SafeMatchCopy;
                        continue;
                    }
                    // Fastpath check: skip LZ4_wildCopy32 when true
                    if (dict == DictDir::WithPrefix64k || mt >= low_prefix) && offset >= 8 {
                        mcopy(buf, op, mt, 8);
                        mcopy(buf, op + 8, mt + 8, 8);
                        mcopy(buf, op + 16, mt + 16, 2);
                        op += length as isize;
                        // continue Fast (assert oend - op >= 64 holds)
                        continue;
                    }
                }

                if check_offset && mt + (dict_size as isize) < low_prefix {
                    output_error!();
                }
                // match starting within external dictionary
                if dict == DictDir::UsingExtDict && mt < low_prefix {
                    if op + length as isize > oend - LASTLITERALS {
                        if partial_decoding {
                            length = length.min((oend - op) as usize);
                        } else {
                            output_error!();
                        }
                    }
                    ext_dict_copy(buf, &mut op, mt, low_prefix, length, dict_bytes);
                    // continue loop (stay in the same state: fast loop condition is re-evaluated by C `continue`)
                    continue;
                }

                // copy match within block
                cpy = op + length as isize;
                if offset < 16 {
                    memcpy_using_offset(buf, op, mt, cpy, offset);
                } else {
                    wild_copy32(buf, op, mt, cpy);
                }
                op = cpy;
            }
            St::Safe => {
                // Main Loop : decode remaining sequences where output < FASTLOOP_SAFE_DISTANCE
                token = sb(src, ip) as u32;
                ip += 1;
                length = (token >> ML_BITS) as usize;

                // two-stage shortcut for the most common case
                if length != RUN_MASK as usize && ip < shortiend && op <= shortoend {
                    // Copy the literals
                    buf[op as usize..op as usize + 16]
                        .copy_from_slice(&src[ip as usize..ip as usize + 16]);
                    op += length as isize;
                    ip += length as isize;

                    length = (token & ML_MASK) as usize;
                    offset = rd_le16(src, ip);
                    ip += 2;
                    mt = op - offset as isize;

                    // Do not deal with overlapping matches.
                    if length != ML_MASK as usize
                        && offset >= 8
                        && (dict == DictDir::WithPrefix64k || mt >= low_prefix)
                    {
                        mcopy(buf, op, mt, 8);
                        mcopy(buf, op + 8, mt + 8, 8);
                        mcopy(buf, op + 16, mt + 16, 2);
                        op += (length + MINMATCH) as isize;
                        continue;
                    }
                    st = St::CopyMatch;
                    continue;
                }

                // decode literal length
                if length == RUN_MASK as usize {
                    let addl =
                        match read_variable_length(src, &mut ip, iend - RUN_MASK as isize, true) {
                            Some(a) => a,
                            None => output_error!(),
                        };
                    length += addl;
                }
                cpy = op + length as isize;
                st = St::SafeLiteralCopy;
            }
            St::SafeLiteralCopy => {
                // copy literals (state also entered from the fast loop; token/length/cpy are set)
                if cpy > oend - MFLIMIT || ip + length as isize > iend - (2 + 1 + LASTLITERALS) {
                    if partial_decoding {
                        if ip + length as isize > iend {
                            if ip > iend {
                                output_error!(); // C would memmove a negative length here
                            }
                            length = (iend - ip) as usize;
                            cpy = op + length as isize;
                        }
                        if cpy > oend {
                            cpy = oend;
                            length = (oend - op) as usize;
                        }
                    } else if ip + length as isize != iend || cpy > oend {
                        output_error!();
                    }
                    // memmove(op, ip, length) from src into buf
                    buf[op as usize..op as usize + length]
                        .copy_from_slice(&src[ip as usize..ip as usize + length]);
                    ip += length as isize;
                    op += length as isize;
                    if !partial_decoding || cpy == oend || ip >= iend - 2 {
                        break;
                    }
                } else {
                    wild_copy8_from_src(buf, op, src, ip, cpy);
                    ip += length as isize;
                    op = cpy;
                }

                // get offset
                offset = rd_le16(src, ip);
                ip += 2;
                mt = op - offset as isize;

                // get matchlength
                length = (token & ML_MASK) as usize;
                st = St::CopyMatch;
            }
            St::CopyMatch => {
                if length == ML_MASK as usize {
                    let addl =
                        match read_variable_length(src, &mut ip, iend - LASTLITERALS + 1, false) {
                            Some(a) => a,
                            None => output_error!(),
                        };
                    length += addl;
                }
                length += MINMATCH;
                st = St::SafeMatchCopy;
            }
            St::SafeMatchCopy => {
                if check_offset && mt + (dict_size as isize) < low_prefix {
                    output_error!();
                }
                // match starting within external dictionary
                if dict == DictDir::UsingExtDict && mt < low_prefix {
                    if op + length as isize > oend - LASTLITERALS {
                        if partial_decoding {
                            length = length.min((oend - op) as usize);
                        } else {
                            output_error!();
                        }
                    }
                    ext_dict_copy(buf, &mut op, mt, low_prefix, length, dict_bytes);
                    st = St::Safe;
                    continue;
                }

                // copy match within block
                cpy = op + length as isize;

                // partialDecoding : may end anywhere within the block
                if partial_decoding && cpy > oend - MATCH_SAFEGUARD_DISTANCE {
                    let mlen = length.min((oend - op) as usize) as isize;
                    let mut m = mt;
                    let match_end = m + mlen;
                    let copy_end = op + mlen;
                    if match_end > op {
                        // overlap copy
                        while op < copy_end {
                            let b = bget(buf, m);
                            buf[op as usize] = b;
                            op += 1;
                            m += 1;
                        }
                    } else {
                        mcopy(buf, op, m, mlen as usize);
                    }
                    op = copy_end;
                    if op == oend {
                        break;
                    }
                    st = St::Safe;
                    continue;
                }

                if offset < 8 {
                    for k in 0..4 {
                        buf[(op + k) as usize] = 0;
                    }
                    for k in 0..4 {
                        let b = bget(buf, mt + k);
                        buf[(op + k) as usize] = b;
                    }
                    mt += INC32TABLE[offset] as isize;
                    mcopy(buf, op + 4, mt, 4);
                    mt -= DEC64TABLE[offset];
                } else {
                    mcopy(buf, op, mt, 8);
                    mt += 8;
                }
                op += 8;

                if cpy > oend - MATCH_SAFEGUARD_DISTANCE {
                    let o_copy_limit = oend - (WILDCOPYLENGTH - 1);
                    if cpy > oend - LASTLITERALS {
                        output_error!();
                    }
                    if op < o_copy_limit {
                        wild_copy8(buf, op, mt, o_copy_limit);
                        mt += o_copy_limit - op;
                        op = o_copy_limit;
                    }
                    while op < cpy {
                        let b = bget(buf, mt);
                        buf[op as usize] = b;
                        op += 1;
                        mt += 1;
                    }
                } else {
                    mcopy(buf, op, mt, 8);
                    if length > 16 {
                        wild_copy8(buf, op + 8, mt + 8, cpy);
                    }
                }
                op = cpy; // wildcopy correction
                st = St::Safe;
            }
        }
        // After a completed fast-loop iteration the C `while(1)` re-enters the fast loop
        // unconditionally: the exit conditions were all checked before using the wildcopy paths.
    }
    (op - dst0) as i32
}

/// copy `length` bytes from the external dictionary (and possibly the start of the
/// current block) to `op`; C: the `dict==usingExtDict && match < lowPrefix` block.
fn ext_dict_copy(
    buf: &mut [u8],
    op: &mut isize,
    mt: isize,
    low_prefix: isize,
    length: usize,
    dict_bytes: &[u8],
) {
    let dict_size = dict_bytes.len();
    if length <= (low_prefix - mt) as usize {
        // match fits entirely within external dictionary : just copy
        let from = dict_size - (low_prefix - mt) as usize;
        buf[*op as usize..*op as usize + length].copy_from_slice(&dict_bytes[from..from + length]);
        *op += length as isize;
    } else {
        // match stretches into both external dictionary and current block
        let copy_size = (low_prefix - mt) as usize;
        let rest_size = length - copy_size;
        let from = dict_size - copy_size;
        buf[*op as usize..*op as usize + copy_size].copy_from_slice(&dict_bytes[from..]);
        *op += copy_size as isize;
        if rest_size > (*op - low_prefix) as usize {
            // overlap copy
            let end_of_match = *op + rest_size as isize;
            let mut copy_from = low_prefix;
            while *op < end_of_match {
                let b = bget(buf, copy_from);
                buf[*op as usize] = b;
                *op += 1;
                copy_from += 1;
            }
        } else {
            mcopy(buf, *op, low_prefix, rest_size);
            *op += rest_size as isize;
        }
    }
}

/// `LZ4_wildCopy8` from the input into the output buffer (copies up to 7 bytes more than needed).
#[inline]
fn wild_copy8_from_src(buf: &mut [u8], d: isize, src: &[u8], s: isize, e: isize) {
    let mut d = d;
    let mut s = s;
    loop {
        buf[d as usize..d as usize + 8].copy_from_slice(&src[s as usize..s as usize + 8]);
        d += 8;
        s += 8;
        if d >= e {
            break;
        }
    }
}

/// `LZ4_wildCopy32` from the input into the output buffer.
#[inline]
fn wild_copy32_from_src(buf: &mut [u8], d: isize, src: &[u8], s: isize, e: isize) {
    let mut d = d;
    let mut s = s;
    loop {
        buf[d as usize..d as usize + 32].copy_from_slice(&src[s as usize..s as usize + 32]);
        d += 32;
        s += 32;
        if d >= e {
            break;
        }
    }
}

/// `LZ4_decompress_safe`.
// C: lib/lz4.c:2345 LZ4_decompress_safe
pub fn decompress_safe(src: &[u8], dst: &mut [u8]) -> i32 {
    let cap = cap32(dst.len());
    decompress_generic(src, dst, 0, cap, false, DictDir::NoDict, 0, &[])
}

/// `LZ4_decompress_safe_partial`.
// C: lib/lz4.c:2353 LZ4_decompress_safe_partial
pub fn decompress_safe_partial(src: &[u8], dst: &mut [u8], target_output_size: i32) -> i32 {
    let cap = cap32(dst.len()).min(target_output_size);
    decompress_generic(src, dst, 0, cap, true, DictDir::NoDict, 0, &[])
}

#[inline]
fn cap32(n: usize) -> i32 {
    if n > i32::MAX as usize {
        i32::MAX
    } else {
        n as i32
    }
}

/// `LZ4_decompress_safe_usingDict` over `buf[dst_off..]` (capacity = remaining bytes).
// C: lib/lz4.c:2612 LZ4_decompress_safe_usingDict
pub fn decompress_safe_using_dict(src: &[u8], buf: &mut [u8], dst_off: usize, dict: Dict) -> i32 {
    let cap = cap32(buf.len() - dst_off);
    match dict {
        Dict::None => decompress_generic(
            src,
            buf,
            dst_off,
            cap,
            false,
            DictDir::NoDict,
            dst_off as isize,
            &[],
        ),
        Dict::Prefix(0) => decompress_generic(
            src,
            buf,
            dst_off,
            cap,
            false,
            DictDir::NoDict,
            dst_off as isize,
            &[],
        ),
        Dict::Prefix(n) => {
            if n >= KB64 - 1 {
                decompress_generic(
                    src,
                    buf,
                    dst_off,
                    cap,
                    false,
                    DictDir::WithPrefix64k,
                    dst_off as isize - KB64 as isize,
                    &[],
                )
            } else {
                decompress_generic(
                    src,
                    buf,
                    dst_off,
                    cap,
                    false,
                    DictDir::NoDict,
                    dst_off as isize - n as isize,
                    &[],
                )
            }
        }
        Dict::Ext(d) => {
            if d.is_empty() {
                decompress_generic(
                    src,
                    buf,
                    dst_off,
                    cap,
                    false,
                    DictDir::NoDict,
                    dst_off as isize,
                    &[],
                )
            } else {
                decompress_generic(
                    src,
                    buf,
                    dst_off,
                    cap,
                    false,
                    DictDir::UsingExtDict,
                    dst_off as isize,
                    d,
                )
            }
        }
    }
}

/// `LZ4_decompress_safe_partial_usingDict`.
// C: lib/lz4.c:2627 LZ4_decompress_safe_partial_usingDict
pub fn decompress_safe_partial_using_dict(
    src: &[u8],
    buf: &mut [u8],
    dst_off: usize,
    target_output_size: i32,
    dict: Dict,
) -> i32 {
    let cap = cap32(buf.len() - dst_off).min(target_output_size);
    match dict {
        Dict::None | Dict::Prefix(0) => decompress_generic(
            src,
            buf,
            dst_off,
            cap,
            true,
            DictDir::NoDict,
            dst_off as isize,
            &[],
        ),
        Dict::Prefix(n) => {
            if n >= KB64 - 1 {
                decompress_generic(
                    src,
                    buf,
                    dst_off,
                    cap,
                    true,
                    DictDir::WithPrefix64k,
                    dst_off as isize - KB64 as isize,
                    &[],
                )
            } else {
                decompress_generic(
                    src,
                    buf,
                    dst_off,
                    cap,
                    true,
                    DictDir::NoDict,
                    dst_off as isize - n as isize,
                    &[],
                )
            }
        }
        Dict::Ext(d) => {
            if d.is_empty() {
                decompress_generic(
                    src,
                    buf,
                    dst_off,
                    cap,
                    true,
                    DictDir::NoDict,
                    dst_off as isize,
                    &[],
                )
            } else {
                decompress_generic(
                    src,
                    buf,
                    dst_off,
                    cap,
                    true,
                    DictDir::UsingExtDict,
                    dst_off as isize,
                    d,
                )
            }
        }
    }
}

/// `LZ4_decompress_safe_withPrefix64k`.
// C: lib/lz4.c:2373 LZ4_decompress_safe_withPrefix64k
pub fn decompress_safe_with_prefix64k(src: &[u8], buf: &mut [u8], dst_off: usize) -> i32 {
    let cap = cap32(buf.len() - dst_off);
    decompress_generic(
        src,
        buf,
        dst_off,
        cap,
        false,
        DictDir::WithPrefix64k,
        dst_off as isize - KB64 as isize,
        &[],
    )
}

// ---------------------------------------------------------------------------------------------
// Legacy decompress_fast (does not know the input size; presumes well-formed input).
// ---------------------------------------------------------------------------------------------

fn read_long_length_no_check(src: &[u8], ip: &mut usize) -> usize {
    let mut l = 0usize;
    loop {
        let b = src.get(*ip).copied().unwrap_or(0) as usize;
        *ip += 1;
        l += b;
        if b != 255 {
            break;
        }
    }
    l
}

/// `LZ4_decompress_unsafe_generic`. Reads past the end of `src` yield zero bytes
/// (C reads out of bounds); `None` input handling is otherwise literal.
// C: lib/lz4.c:1795 LZ4_decompress_unsafe_generic
fn decompress_unsafe_generic(
    src: &[u8],
    buf: &mut [u8],
    dst_off: usize,
    decompressed_size: i32,
    prefix_size: usize,
    dict_bytes: &[u8],
) -> i32 {
    let mut ip: usize = 0;
    let mut op: isize = dst_off as isize;
    let oend: isize = op + decompressed_size as isize;
    let prefix_start: isize = dst_off as isize - prefix_size as isize;
    let dict_size = dict_bytes.len();
    loop {
        let token = src.get(ip).copied().unwrap_or(0) as u32;
        ip += 1;
        let mut ll = (token >> ML_BITS) as usize;
        if ll == 15 {
            ll += read_long_length_no_check(src, &mut ip);
        }
        if ((oend - op) as usize) < ll {
            return -1;
        }
        for k in 0..ll {
            buf[op as usize + k] = src.get(ip + k).copied().unwrap_or(0);
        }
        op += ll as isize;
        ip += ll;
        if (oend - op) < MFLIMIT {
            if op == oend {
                break;
            }
            return -1;
        }
        let mut ml = (token & 15) as usize;
        let offset = (src.get(ip).copied().unwrap_or(0) as usize)
            | ((src.get(ip + 1).copied().unwrap_or(0) as usize) << 8);
        ip += 2;
        if ml == 15 {
            ml += read_long_length_no_check(src, &mut ip);
        }
        ml += MINMATCH;
        if ((oend - op) as usize) < ml {
            return -1;
        }
        let mut mt: isize = op - offset as isize;
        if offset > (op - prefix_start) as usize + dict_size {
            return -1;
        }
        if offset > (op - prefix_start) as usize {
            // extDict scenario
            let ext_match = dict_size - (offset - (op - prefix_start) as usize);
            let extml = dict_size - ext_match;
            if extml > ml {
                buf[op as usize..op as usize + ml]
                    .copy_from_slice(&dict_bytes[ext_match..ext_match + ml]);
                op += ml as isize;
                ml = 0;
            } else {
                buf[op as usize..op as usize + extml].copy_from_slice(&dict_bytes[ext_match..]);
                op += extml as isize;
                ml -= extml;
            }
            mt = prefix_start;
        }
        for u in 0..ml {
            let b = bget(buf, mt + u as isize);
            buf[op as usize + u] = b;
        }
        op += ml as isize;
        if (oend - op) < LASTLITERALS {
            return -1;
        }
    }
    ip as i32
}

/// `LZ4_decompress_fast` (deprecated): `dst.len()` is the original size. Returns the
/// number of input bytes read, or a negative value on error.
// C: lib/lz4.c:2362 LZ4_decompress_fast
pub fn decompress_fast(src: &[u8], dst: &mut [u8]) -> i32 {
    let n = cap32(dst.len());
    decompress_unsafe_generic(src, dst, 0, n, 0, &[])
}

/// `LZ4_decompress_fast_usingDict` (deprecated).
// C: lib/lz4.c:2642 LZ4_decompress_fast_usingDict
pub fn decompress_fast_using_dict(src: &[u8], buf: &mut [u8], dst_off: usize, dict: Dict) -> i32 {
    let n = cap32(buf.len() - dst_off);
    match dict {
        Dict::None | Dict::Prefix(0) => decompress_unsafe_generic(src, buf, dst_off, n, 0, &[]),
        Dict::Prefix(p) => decompress_unsafe_generic(src, buf, dst_off, n, p, &[]),
        Dict::Ext(d) => {
            if d.is_empty() {
                decompress_unsafe_generic(src, buf, dst_off, n, 0, &[])
            } else {
                decompress_unsafe_generic(src, buf, dst_off, n, 0, d)
            }
        }
    }
}

/// `LZ4_decoderRingBufferSize`.
// C: lib/lz4.c:2508 LZ4_decoderRingBufferSize
pub fn decoder_ring_buffer_size(max_block_size: i32) -> i32 {
    if max_block_size < 0 {
        return 0;
    }
    if max_block_size > crate::MAX_INPUT_SIZE {
        return 0;
    }
    let m = max_block_size.max(16);
    65536 + 14 + m
}
