//! FSE shared structures and the decoding half (C: lib/common/fse.h, fse_decompress.c,
//! entropy_common.c `FSE_readNCount`).

use super::bitstream::{BitDStream, BitDStreamStatus};
use super::consts::{
    fse_tablestep, FSE_MAX_SYMBOL_VALUE, FSE_MAX_TABLELOG, FSE_MIN_TABLELOG,
    FSE_TABLELOG_ABSOLUTE_MAX,
};
use super::error::{ErrorCode, ZResult};
use super::mem::{count_trailing_zeros32, highbit32, read_le32};

/// C: `FSE_decode_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FseDecode {
    pub new_state: u16,
    pub symbol: u8,
    pub nb_bits: u8,
}

/// C: `FSE_DTable` (header + decode cells).
#[derive(Clone, Debug)]
pub struct FseDTable {
    pub table_log: u32,
    pub fast_mode: bool,
    pub table: Vec<FseDecode>,
}

impl FseDTable {
    /// Empty table with capacity for `max_table_log`.
    pub fn new(max_table_log: u32) -> Self {
        FseDTable {
            table_log: 0,
            fast_mode: false,
            table: vec![FseDecode::default(); 1usize << max_table_log],
        }
    }
}

/// C: `FSE_readNCount`. Returns the number of header bytes consumed.
/// `normalized_counter` must have at least `*max_symbol_value + 1` entries.
pub fn read_ncount(
    normalized_counter: &mut [i16],
    max_symbol_value: &mut u32,
    table_log_ptr: &mut u32,
    header: &[u8],
) -> ZResult<usize> {
    let hb_size = header.len();
    if hb_size < 8 {
        let mut buffer = [0u8; 8];
        buffer[..hb_size].copy_from_slice(header);
        let count_size = read_ncount(normalized_counter, max_symbol_value, table_log_ptr, &buffer)?;
        if count_size > hb_size {
            return Err(ErrorCode::CorruptionDetected);
        }
        return Ok(count_size);
    }
    let iend = hb_size;
    let mut ip: usize = 0;
    let max_sv1 = *max_symbol_value as usize + 1;
    let mut previous0 = false;
    let mut charnum: usize = 0;

    for c in normalized_counter[..max_sv1].iter_mut() {
        *c = 0;
    }
    let mut bit_stream = read_le32(header, ip);
    let mut nb_bits = ((bit_stream & 0xF) + FSE_MIN_TABLELOG) as i32;
    if nb_bits as u32 > FSE_TABLELOG_ABSOLUTE_MAX {
        return Err(ErrorCode::TableLogTooLarge);
    }
    bit_stream >>= 4;
    let mut bit_count: i32 = 4;
    *table_log_ptr = nb_bits as u32;
    let mut remaining: i32 = (1 << nb_bits) + 1;
    let mut threshold: i32 = 1 << nb_bits;
    nb_bits += 1;

    loop {
        if previous0 {
            let mut repeats = (count_trailing_zeros32(!bit_stream | 0x8000_0000) >> 1) as i32;
            while repeats >= 12 {
                charnum += 3 * 12;
                if ip + 7 <= iend {
                    ip += 3;
                } else {
                    bit_count -= 8 * (iend as i32 - 7 - ip as i32);
                    bit_count &= 31;
                    ip = iend - 4;
                }
                bit_stream = read_le32(header, ip) >> bit_count;
                repeats = (count_trailing_zeros32(!bit_stream | 0x8000_0000) >> 1) as i32;
            }
            charnum += 3 * repeats as usize;
            bit_stream >>= 2 * repeats;
            bit_count += 2 * repeats;

            charnum += (bit_stream & 3) as usize;
            bit_count += 2;

            if charnum >= max_sv1 {
                break;
            }

            if ip + 7 <= iend || ip + ((bit_count >> 3) as usize) + 4 <= iend {
                ip += (bit_count >> 3) as usize;
                bit_count &= 7;
            } else {
                bit_count -= 8 * (iend as i32 - 4 - ip as i32);
                bit_count &= 31;
                ip = iend - 4;
            }
            bit_stream = read_le32(header, ip) >> bit_count;
        }
        {
            let max = (2 * threshold - 1) - remaining;
            let mut count: i32;
            if ((bit_stream & (threshold as u32 - 1)) as i32) < max {
                count = (bit_stream & (threshold as u32 - 1)) as i32;
                bit_count += nb_bits - 1;
            } else {
                count = (bit_stream & (2 * threshold as u32 - 1)) as i32;
                if count >= threshold {
                    count -= max;
                }
                bit_count += nb_bits;
            }

            count -= 1;
            if count >= 0 {
                remaining -= count;
            } else {
                remaining += count;
            }
            normalized_counter[charnum] = count as i16;
            charnum += 1;
            previous0 = count == 0;

            if remaining < threshold {
                if remaining <= 1 {
                    break;
                }
                nb_bits = highbit32(remaining as u32) as i32 + 1;
                threshold = 1 << (nb_bits - 1);
            }
            if charnum >= max_sv1 {
                break;
            }

            if ip + 7 <= iend || ip + ((bit_count >> 3) as usize) + 4 <= iend {
                ip += (bit_count >> 3) as usize;
                bit_count &= 7;
            } else {
                bit_count -= 8 * (iend as i32 - 4 - ip as i32);
                bit_count &= 31;
                ip = iend - 4;
            }
            bit_stream = read_le32(header, ip) >> bit_count;
        }
    }
    if remaining != 1 {
        return Err(ErrorCode::CorruptionDetected);
    }
    if charnum > max_sv1 {
        return Err(ErrorCode::MaxSymbolValueTooSmall);
    }
    if bit_count > 32 {
        return Err(ErrorCode::CorruptionDetected);
    }
    *max_symbol_value = (charnum - 1) as u32;
    ip += ((bit_count + 7) >> 3) as usize;
    Ok(ip)
}

/// C: `FSE_buildDTable_wksp` (decode table for byte symbols).
pub fn build_dtable(
    dt: &mut FseDTable,
    normalized_counter: &[i16],
    max_symbol_value: u32,
    table_log: u32,
) -> ZResult<()> {
    if max_symbol_value as usize > FSE_MAX_SYMBOL_VALUE {
        return Err(ErrorCode::MaxSymbolValueTooLarge);
    }
    if table_log > FSE_MAX_TABLELOG {
        return Err(ErrorCode::TableLogTooLarge);
    }
    let max_sv1 = max_symbol_value as usize + 1;
    let table_size = 1usize << table_log;
    let mut high_threshold = table_size - 1;
    if dt.table.len() < table_size {
        dt.table.resize(table_size, FseDecode::default());
    }
    let mut symbol_next = [0u16; FSE_MAX_SYMBOL_VALUE + 1];

    dt.table_log = table_log;
    dt.fast_mode = true;
    let large_limit = (1i32 << (table_log - 1)) as i16;
    for (s, &n) in normalized_counter.iter().enumerate().take(max_sv1) {
        if n == -1 {
            dt.table[high_threshold].symbol = s as u8;
            high_threshold = high_threshold.wrapping_sub(1);
            symbol_next[s] = 1;
        } else {
            if n >= large_limit {
                dt.fast_mode = false;
            }
            symbol_next[s] = n as u16;
        }
    }

    let table_mask = table_size - 1;
    let step = fse_tablestep(table_size);
    let mut position = 0usize;
    for (s, &n) in normalized_counter.iter().enumerate().take(max_sv1) {
        for _ in 0..n.max(0) {
            dt.table[position].symbol = s as u8;
            position = (position + step) & table_mask;
            while position > high_threshold {
                position = (position + step) & table_mask;
            }
        }
    }
    if position != 0 {
        return Err(ErrorCode::Generic);
    }

    for cell in dt.table[..table_size].iter_mut() {
        let symbol = cell.symbol;
        let next_state = symbol_next[symbol as usize];
        symbol_next[symbol as usize] = next_state.wrapping_add(1);
        let nb = table_log - highbit32(u32::from(next_state));
        cell.nb_bits = nb as u8;
        cell.new_state = ((u32::from(next_state) << nb) - table_size as u32) as u16;
    }
    Ok(())
}

/// C: `FSE_DState_t`.
#[derive(Clone, Copy, Debug, Default)]
pub struct FseDState {
    pub state: usize,
}

impl FseDState {
    /// C: `FSE_initDState`.
    pub fn init(bit_d: &mut BitDStream<'_>, dt: &FseDTable) -> Self {
        let state = bit_d.read_bits(dt.table_log) as usize;
        bit_d.reload();
        FseDState { state }
    }

    /// C: `FSE_peekSymbol`.
    #[inline]
    pub fn peek_symbol(&self, dt: &FseDTable) -> u8 {
        dt.table[self.state].symbol
    }

    /// C: `FSE_updateState`.
    #[inline]
    pub fn update_state(&mut self, dt: &FseDTable, bit_d: &mut BitDStream<'_>) {
        let d = dt.table[self.state];
        let low = bit_d.read_bits(u32::from(d.nb_bits));
        self.state = d.new_state as usize + low as usize;
    }

    /// C: `FSE_decodeSymbol`.
    #[inline]
    pub fn decode_symbol(&mut self, dt: &FseDTable, bit_d: &mut BitDStream<'_>) -> u8 {
        let d = dt.table[self.state];
        let low = bit_d.read_bits(u32::from(d.nb_bits));
        self.state = d.new_state as usize + low as usize;
        d.symbol
    }

    /// C: `FSE_decodeSymbolFast`.
    #[inline]
    pub fn decode_symbol_fast(&mut self, dt: &FseDTable, bit_d: &mut BitDStream<'_>) -> u8 {
        let d = dt.table[self.state];
        let low = bit_d.read_bits_fast(u32::from(d.nb_bits));
        self.state = d.new_state as usize + low as usize;
        d.symbol
    }

    /// C: `FSE_endOfDState`.
    #[inline]
    pub fn end_of_dstate(&self) -> bool {
        self.state == 0
    }
}

/// C: `FSE_decompress_usingDTable_generic`.
fn decompress_using_dtable(
    dst: &mut [u8],
    csrc: &[u8],
    dt: &FseDTable,
    fast: bool,
) -> ZResult<usize> {
    let omax = dst.len();
    let mut op = 0usize;
    let mut bit_d = BitDStream::new(csrc)?;
    let mut s1 = FseDState::init(&mut bit_d, dt);
    let mut s2 = FseDState::init(&mut bit_d, dt);

    macro_rules! get {
        ($s:expr) => {
            if fast {
                $s.decode_symbol_fast(dt, &mut bit_d)
            } else {
                $s.decode_symbol(dt, &mut bit_d)
            }
        };
    }

    // 4 symbols per loop; `olimit = omax - 3` (wrapping like pointer arithmetic is irrelevant: op >= 0).
    while bit_d.reload() == BitDStreamStatus::Unfinished && op + 3 < omax {
        dst[op] = get!(s1);
        // FSE_MAX_TABLELOG*2+7 = 31 <= 64: no extra reloads needed on 64-bit.
        dst[op + 1] = get!(s2);
        dst[op + 2] = get!(s1);
        dst[op + 3] = get!(s2);
        op += 4;
    }

    loop {
        if op + 2 > omax {
            return Err(ErrorCode::DstSizeTooSmall);
        }
        dst[op] = get!(s1);
        op += 1;
        if bit_d.reload() == BitDStreamStatus::Overflow {
            dst[op] = get!(s2);
            op += 1;
            break;
        }
        if op + 2 > omax {
            return Err(ErrorCode::DstSizeTooSmall);
        }
        dst[op] = get!(s2);
        op += 1;
        if bit_d.reload() == BitDStreamStatus::Overflow {
            dst[op] = get!(s1);
            op += 1;
            break;
        }
    }
    Ok(op)
}

/// C: `FSE_decompress_wksp_bmi2` with a fresh workspace (used for Huffman weights).
pub fn decompress(dst: &mut [u8], csrc: &[u8], max_log: u32) -> ZResult<usize> {
    let mut ncount = [0i16; FSE_MAX_SYMBOL_VALUE + 1];
    let mut max_symbol_value = FSE_MAX_SYMBOL_VALUE as u32;
    let mut table_log = 0u32;
    let ncount_len = read_ncount(&mut ncount, &mut max_symbol_value, &mut table_log, csrc)?;
    if table_log > max_log {
        return Err(ErrorCode::TableLogTooLarge);
    }
    let rest = &csrc[ncount_len..];
    let mut dt = FseDTable::new(table_log);
    build_dtable(&mut dt, &ncount, max_symbol_value, table_log)?;
    let fast = dt.fast_mode;
    decompress_using_dtable(dst, rest, &dt, fast)
}
