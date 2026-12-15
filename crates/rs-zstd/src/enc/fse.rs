//! FSE encoder. C: lib/compress/fse_compress.c, common/fse.h, common/entropy_common.c (readNCount)
use super::util::highbit32;
use super::{Res, ZErr};

pub const FSE_MAX_TABLELOG: u32 = 12;
pub const FSE_DEFAULT_TABLELOG: u32 = 11;
pub const FSE_MIN_TABLELOG: u32 = 5;
pub const FSE_NCOUNTBOUND: usize = 512;

#[inline]
pub fn fse_tablestep(table_size: u32) -> u32 {
    (table_size >> 1) + (table_size >> 3) + 3
}

#[derive(Clone, Copy, Default, Debug)]
pub struct SymbolTT {
    pub delta_find_state: i32,
    pub delta_nb_bits: u32,
}

/// C: FSE_CTable (header + stateTable + symbolTT), kept as separate vectors.
#[derive(Clone, Debug)]
pub struct FseCTable {
    pub table_log: u32,
    pub max_symbol: u32,
    pub state_table: Vec<u16>,
    pub symbol_tt: Vec<SymbolTT>,
}

impl FseCTable {
    pub fn new(max_table_log: u32, max_symbol: u32) -> Self {
        FseCTable {
            table_log: 0,
            max_symbol: 0,
            state_table: vec![0u16; (1usize << max_table_log).max(2)],
            symbol_tt: vec![SymbolTT::default(); max_symbol as usize + 1],
        }
    }
}

/// C: FSE_buildCTable_wksp
pub fn build_ctable(
    ct: &mut FseCTable,
    normalized_counter: &[i16],
    max_symbol_value: u32,
    table_log: u32,
) -> Res<()> {
    let table_size = 1u32 << table_log;
    let table_mask = table_size - 1;
    let step = fse_tablestep(table_size);
    let max_sv1 = max_symbol_value + 1;
    let mut cumul = vec![0u16; max_sv1 as usize + 1];
    let mut table_symbol = vec![0u8; table_size as usize];
    let mut high_threshold = table_size - 1;

    if ct.state_table.len() < table_size as usize || ct.symbol_tt.len() < max_sv1 as usize {
        return Err(ZErr::TableLogTooLarge);
    }
    ct.table_log = table_log;
    ct.max_symbol = max_symbol_value;

    cumul[0] = 0;
    for u in 1..=max_sv1 as usize {
        if normalized_counter[u - 1] == -1 {
            cumul[u] = cumul[u - 1] + 1;
            table_symbol[high_threshold as usize] = (u - 1) as u8;
            high_threshold = high_threshold.wrapping_sub(1);
        } else {
            cumul[u] = cumul[u - 1].wrapping_add(normalized_counter[u - 1] as u16);
        }
    }
    cumul[max_sv1 as usize] = (table_size + 1) as u16;

    {
        let mut position = 0u32;
        for symbol in 0..max_sv1 {
            let freq = normalized_counter[symbol as usize];
            for _ in 0..freq.max(0) {
                table_symbol[position as usize] = symbol as u8;
                position = (position + step) & table_mask;
                while position > high_threshold {
                    position = (position + step) & table_mask;
                }
            }
        }
        debug_assert_eq!(position, 0);
    }

    for u in 0..table_size {
        let s = table_symbol[u as usize] as usize;
        ct.state_table[cumul[s] as usize] = (table_size + u) as u16;
        cumul[s] += 1;
    }

    let mut total: u32 = 0;
    for s in 0..=max_symbol_value as usize {
        match normalized_counter[s] {
            0 => {
                ct.symbol_tt[s].delta_nb_bits =
                    ((table_log + 1) << 16).wrapping_sub(1 << table_log);
            }
            -1 | 1 => {
                ct.symbol_tt[s].delta_nb_bits = (table_log << 16).wrapping_sub(1 << table_log);
                ct.symbol_tt[s].delta_find_state = total.wrapping_sub(1) as i32;
                total += 1;
            }
            n => {
                let max_bits_out = table_log - highbit32((n as u32) - 1);
                let min_state_plus = (n as u32) << max_bits_out;
                ct.symbol_tt[s].delta_nb_bits = (max_bits_out << 16).wrapping_sub(min_state_plus);
                ct.symbol_tt[s].delta_find_state = total.wrapping_sub(n as u32) as i32;
                total += n as u32;
            }
        }
    }
    Ok(())
}

/// C: FSE_NCountWriteBound
pub fn ncount_write_bound(max_symbol_value: u32, table_log: u32) -> usize {
    let max_header_size =
        (((max_symbol_value as usize + 1) * table_log as usize + 4 + 2) / 8) + 1 + 2;
    if max_symbol_value != 0 {
        max_header_size
    } else {
        FSE_NCOUNTBOUND
    }
}

fn write_ncount_generic(
    header: &mut [u8],
    normalized_counter: &[i16],
    max_symbol_value: u32,
    table_log: u32,
    write_is_safe: bool,
) -> Res<usize> {
    let oend = header.len() as isize;
    let mut out: usize = 0;
    let table_size = 1i32 << table_log;
    let mut bit_stream: u32 = 0;
    let mut bit_count: i32 = 0;
    let mut symbol: u32 = 0;
    let alphabet_size = max_symbol_value + 1;
    let mut previous_is_0 = false;

    bit_stream = bit_stream.wrapping_add((table_log - FSE_MIN_TABLELOG) << bit_count);
    bit_count += 4;

    let mut remaining = table_size + 1;
    let mut threshold = table_size;
    let mut nb_bits = table_log as i32 + 1;

    macro_rules! chk {
        () => {
            if !write_is_safe && (out as isize) > oend - 2 {
                return Err(ZErr::DstSizeTooSmall);
            }
        };
    }
    macro_rules! put16 {
        () => {
            header[out] = bit_stream as u8;
            header[out + 1] = (bit_stream >> 8) as u8;
            out += 2;
        };
    }

    while symbol < alphabet_size && remaining > 1 {
        if previous_is_0 {
            let mut start = symbol;
            while symbol < alphabet_size && normalized_counter[symbol as usize] == 0 {
                symbol += 1;
            }
            if symbol == alphabet_size {
                break;
            }
            while symbol >= start + 24 {
                start += 24;
                bit_stream = bit_stream.wrapping_add(0xFFFFu32 << bit_count);
                chk!();
                put16!();
                bit_stream >>= 16;
            }
            while symbol >= start + 3 {
                start += 3;
                bit_stream = bit_stream.wrapping_add(3u32 << bit_count);
                bit_count += 2;
            }
            bit_stream = bit_stream.wrapping_add((symbol - start) << bit_count);
            bit_count += 2;
            if bit_count > 16 {
                chk!();
                put16!();
                bit_stream >>= 16;
                bit_count -= 16;
            }
        }
        {
            let mut count = normalized_counter[symbol as usize] as i32;
            symbol += 1;
            let max = (2 * threshold - 1) - remaining;
            remaining -= if count < 0 { -count } else { count };
            count += 1;
            if count >= threshold {
                count += max;
            }
            bit_stream = bit_stream.wrapping_add((count as u32) << bit_count);
            bit_count += nb_bits;
            bit_count -= (count < max) as i32;
            previous_is_0 = count == 1;
            if remaining < 1 {
                return Err(ZErr::Generic);
            }
            while remaining < threshold {
                nb_bits -= 1;
                threshold >>= 1;
            }
        }
        if bit_count > 16 {
            chk!();
            put16!();
            bit_stream >>= 16;
            bit_count -= 16;
        }
    }

    if remaining != 1 {
        return Err(ZErr::Generic);
    }

    chk!();
    header[out] = bit_stream as u8;
    header[out + 1] = (bit_stream >> 8) as u8;
    out += ((bit_count + 7) / 8) as usize;
    Ok(out)
}

/// C: FSE_writeNCount
pub fn write_ncount(
    buffer: &mut [u8],
    normalized_counter: &[i16],
    max_symbol_value: u32,
    table_log: u32,
) -> Res<usize> {
    if table_log > FSE_MAX_TABLELOG {
        return Err(ZErr::TableLogTooLarge);
    }
    if table_log < FSE_MIN_TABLELOG {
        return Err(ZErr::Generic);
    }
    let safe = buffer.len() >= ncount_write_bound(max_symbol_value, table_log);
    write_ncount_generic(
        buffer,
        normalized_counter,
        max_symbol_value,
        table_log,
        safe,
    )
}

fn fse_min_table_log(src_size: usize, max_symbol_value: u32) -> u32 {
    let min_bits_src = highbit32(src_size as u32) + 1;
    let min_bits_symbols = highbit32(max_symbol_value) + 2;
    min_bits_src.min(min_bits_symbols)
}

/// C: FSE_optimalTableLog_internal
pub fn optimal_table_log_internal(
    max_table_log: u32,
    src_size: usize,
    max_symbol_value: u32,
    minus: u32,
) -> u32 {
    let max_bits_src = highbit32((src_size - 1) as u32).wrapping_sub(minus);
    let mut table_log = max_table_log;
    let min_bits = fse_min_table_log(src_size, max_symbol_value);
    if table_log == 0 {
        table_log = FSE_DEFAULT_TABLELOG;
    }
    if max_bits_src < table_log {
        table_log = max_bits_src;
    }
    if min_bits > table_log {
        table_log = min_bits;
    }
    if table_log < FSE_MIN_TABLELOG {
        table_log = FSE_MIN_TABLELOG;
    }
    if table_log > FSE_MAX_TABLELOG {
        table_log = FSE_MAX_TABLELOG;
    }
    table_log
}

/// C: FSE_optimalTableLog
pub fn optimal_table_log(max_table_log: u32, src_size: usize, max_symbol_value: u32) -> u32 {
    optimal_table_log_internal(max_table_log, src_size, max_symbol_value, 2)
}

fn normalize_m2(
    norm: &mut [i16],
    table_log: u32,
    count: &[u32],
    mut total: usize,
    max_symbol_value: u32,
    low_prob_count: i16,
) -> Res<()> {
    const NOT_YET_ASSIGNED: i16 = -2;
    let mut distributed: u32 = 0;

    let low_threshold = (total >> table_log) as u32;
    let mut low_one = ((total * 3) >> (table_log + 1)) as u32;

    for s in 0..=max_symbol_value as usize {
        if count[s] == 0 {
            norm[s] = 0;
            continue;
        }
        if count[s] <= low_threshold {
            norm[s] = low_prob_count;
            distributed += 1;
            total -= count[s] as usize;
            continue;
        }
        if count[s] <= low_one {
            norm[s] = 1;
            distributed += 1;
            total -= count[s] as usize;
            continue;
        }
        norm[s] = NOT_YET_ASSIGNED;
    }
    let mut to_distribute = (1u32 << table_log).wrapping_sub(distributed);

    if to_distribute == 0 {
        return Ok(());
    }

    if (total / to_distribute as usize) > low_one as usize {
        low_one = ((total * 3) / (to_distribute as usize * 2)) as u32;
        for s in 0..=max_symbol_value as usize {
            if norm[s] == NOT_YET_ASSIGNED && count[s] <= low_one {
                norm[s] = 1;
                distributed += 1;
                total -= count[s] as usize;
            }
        }
        to_distribute = (1u32 << table_log).wrapping_sub(distributed);
    }

    if distributed == max_symbol_value + 1 {
        let mut max_v = 0usize;
        let mut max_c = 0u32;
        for s in 0..=max_symbol_value as usize {
            if count[s] > max_c {
                max_v = s;
                max_c = count[s];
            }
        }
        norm[max_v] = norm[max_v].wrapping_add(to_distribute as i16);
        return Ok(());
    }

    if total == 0 {
        let mut s = 0usize;
        while to_distribute > 0 {
            if norm[s] > 0 {
                to_distribute -= 1;
                norm[s] += 1;
            }
            s = (s + 1) % (max_symbol_value as usize + 1);
        }
        return Ok(());
    }

    {
        let v_step_log: u64 = 62 - table_log as u64;
        let mid: u64 = (1u64 << (v_step_log - 1)) - 1;
        let r_step: u64 =
            ((((1u64 << v_step_log) * to_distribute as u64) + mid) / (total as u32) as u64) as u64;
        let mut tmp_total: u64 = mid;
        for s in 0..=max_symbol_value as usize {
            if norm[s] == NOT_YET_ASSIGNED {
                let end = tmp_total.wrapping_add((count[s] as u64).wrapping_mul(r_step));
                let s_start = (tmp_total >> v_step_log) as u32;
                let s_end = (end >> v_step_log) as u32;
                let weight = s_end.wrapping_sub(s_start);
                if weight < 1 {
                    return Err(ZErr::Generic);
                }
                norm[s] = weight as i16;
                tmp_total = end;
            }
        }
    }
    Ok(())
}

/// C: FSE_normalizeCount. Returns the tableLog used (0 for the RLE special case).
pub fn normalize_count(
    normalized_counter: &mut [i16],
    mut table_log: u32,
    count: &[u32],
    total: usize,
    max_symbol_value: u32,
    use_low_prob_count: bool,
) -> Res<u32> {
    if table_log == 0 {
        table_log = FSE_DEFAULT_TABLELOG;
    }
    if table_log < FSE_MIN_TABLELOG {
        return Err(ZErr::Generic);
    }
    if table_log > FSE_MAX_TABLELOG {
        return Err(ZErr::TableLogTooLarge);
    }
    if table_log < fse_min_table_log(total, max_symbol_value) {
        return Err(ZErr::Generic);
    }
    {
        const RTB_TABLE: [u32; 8] = [0, 473195, 504333, 520860, 550000, 700000, 750000, 830000];
        let low_prob_count: i16 = if use_low_prob_count { -1 } else { 1 };
        let scale: u64 = 62 - table_log as u64;
        let step: u64 = (1u64 << 62) / (total as u32) as u64;
        let v_step: u64 = 1u64 << (scale - 20);
        let mut still_to_distribute: i32 = 1 << table_log;
        let mut largest: usize = 0;
        let mut largest_p: i16 = 0;
        let low_threshold = (total >> table_log) as u32;

        for s in 0..=max_symbol_value as usize {
            if count[s] as usize == total {
                return Ok(0);
            }
            if count[s] == 0 {
                normalized_counter[s] = 0;
                continue;
            }
            if count[s] <= low_threshold {
                normalized_counter[s] = low_prob_count;
                still_to_distribute -= 1;
            } else {
                let mut proba = (((count[s] as u64).wrapping_mul(step)) >> scale) as i16;
                if proba < 8 {
                    let rest_to_beat = v_step * RTB_TABLE[proba as usize] as u64;
                    let lhs = (count[s] as u64)
                        .wrapping_mul(step)
                        .wrapping_sub((proba as u64) << scale);
                    proba += (lhs > rest_to_beat) as i16;
                }
                if proba > largest_p {
                    largest_p = proba;
                    largest = s;
                }
                normalized_counter[s] = proba;
                still_to_distribute -= proba as i32;
            }
        }
        if -still_to_distribute >= (normalized_counter[largest] >> 1) as i32 {
            normalize_m2(
                normalized_counter,
                table_log,
                count,
                total,
                max_symbol_value,
                low_prob_count,
            )?;
        } else {
            normalized_counter[largest] =
                normalized_counter[largest].wrapping_add(still_to_distribute as i16);
        }
    }
    Ok(table_log)
}

/// C: FSE_buildCTable_rle
pub fn build_ctable_rle(ct: &mut FseCTable, symbol_value: u8) {
    ct.table_log = 0;
    ct.max_symbol = symbol_value as u32;
    ct.state_table[0] = 0;
    ct.state_table[1] = 0;
    let s = symbol_value as usize;
    if ct.symbol_tt.len() <= s {
        ct.symbol_tt.resize(s + 1, SymbolTT::default());
    }
    ct.symbol_tt[s].delta_nb_bits = 0;
    ct.symbol_tt[s].delta_find_state = 0;
}

/// C: BIT_CStream_t (bitstream.h)
pub struct BitC<'a> {
    container: u64,
    bit_pos: u32,
    dst: &'a mut [u8],
    ptr: usize,
    end_ptr: usize,
}

const BIT_MASK: [u32; 32] = [
    0, 1, 3, 7, 0xF, 0x1F, 0x3F, 0x7F, 0xFF, 0x1FF, 0x3FF, 0x7FF, 0xFFF, 0x1FFF, 0x3FFF, 0x7FFF,
    0xFFFF, 0x1FFFF, 0x3FFFF, 0x7FFFF, 0xFFFFF, 0x1FFFFF, 0x3FFFFF, 0x7FFFFF, 0xFFFFFF, 0x1FFFFFF,
    0x3FFFFFF, 0x7FFFFFF, 0xFFFFFFF, 0x1FFFFFFF, 0x3FFFFFFF, 0x7FFFFFFF,
];

impl<'a> BitC<'a> {
    pub fn new(dst: &'a mut [u8]) -> Res<Self> {
        if dst.len() <= 8 {
            return Err(ZErr::DstSizeTooSmall);
        }
        let end_ptr = dst.len() - 8;
        Ok(BitC {
            container: 0,
            bit_pos: 0,
            dst,
            ptr: 0,
            end_ptr,
        })
    }
    #[inline(always)]
    pub fn add_bits(&mut self, value: u64, nb_bits: u32) {
        self.container |= (value & BIT_MASK[nb_bits as usize] as u64) << self.bit_pos;
        self.bit_pos += nb_bits;
    }
    #[inline(always)]
    pub fn add_bits_fast(&mut self, value: u64, nb_bits: u32) {
        self.container |= value << self.bit_pos;
        self.bit_pos += nb_bits;
    }
    #[inline(always)]
    fn write_container(&mut self) {
        let n = (self.dst.len() - self.ptr).min(8);
        let bytes = self.container.to_le_bytes();
        self.dst[self.ptr..self.ptr + n].copy_from_slice(&bytes[..n]);
    }
    #[inline(always)]
    pub fn flush_bits(&mut self) {
        let nb_bytes = (self.bit_pos >> 3) as usize;
        self.write_container();
        self.ptr += nb_bytes;
        if self.ptr > self.end_ptr {
            self.ptr = self.end_ptr;
        }
        self.bit_pos &= 7;
        self.container >>= nb_bytes * 8;
    }
    /// C: BIT_closeCStream; returns 0 on overflow.
    pub fn close(&mut self) -> usize {
        self.add_bits_fast(1, 1);
        self.flush_bits();
        if self.ptr >= self.end_ptr {
            return 0;
        }
        self.ptr + (self.bit_pos > 0) as usize
    }
}

pub struct CState {
    value: i64,
    state_log: u32,
}

impl CState {
    fn init(ct: &FseCTable) -> Self {
        CState {
            value: 1i64 << ct.table_log,
            state_log: ct.table_log,
        }
    }
    pub fn init2(ct: &FseCTable, symbol: u32) -> Self {
        let mut st = CState::init(ct);
        let tt = ct.symbol_tt[symbol as usize];
        let nb_bits_out = (tt.delta_nb_bits.wrapping_add(1 << 15)) >> 16;
        let v = (nb_bits_out << 16).wrapping_sub(tt.delta_nb_bits);
        let idx = ((v >> nb_bits_out) as i64 + tt.delta_find_state as i64) as usize;
        st.value = ct.state_table[idx] as i64;
        st
    }
    #[inline(always)]
    pub fn encode(&mut self, bit_c: &mut BitC, ct: &FseCTable, symbol: u32) {
        let tt = ct.symbol_tt[symbol as usize];
        let nb_bits_out = ((self.value as u32).wrapping_add(tt.delta_nb_bits)) >> 16;
        bit_c.add_bits(self.value as u64, nb_bits_out);
        let idx = ((self.value >> nb_bits_out) + tt.delta_find_state as i64) as usize;
        self.value = ct.state_table[idx] as i64;
    }
    pub fn flush(&self, bit_c: &mut BitC) {
        bit_c.add_bits(self.value as u64, self.state_log);
        bit_c.flush_bits();
    }
}

/// C: FSE_compress_usingCTable. Returns 0 when it does not fit.
pub fn compress_using_ctable(dst: &mut [u8], src: &[u8], ct: &FseCTable) -> usize {
    let mut src_size = src.len();
    if src_size <= 2 {
        return 0;
    }
    let mut bit_c = match BitC::new(dst) {
        Ok(b) => b,
        Err(_) => return 0,
    };
    let mut ip = src_size;
    let mut st1;
    let mut st2;
    if src_size & 1 != 0 {
        ip -= 1;
        st1 = CState::init2(ct, src[ip] as u32);
        ip -= 1;
        st2 = CState::init2(ct, src[ip] as u32);
        ip -= 1;
        st1.encode(&mut bit_c, ct, src[ip] as u32);
        bit_c.flush_bits();
    } else {
        ip -= 1;
        st2 = CState::init2(ct, src[ip] as u32);
        ip -= 1;
        st1 = CState::init2(ct, src[ip] as u32);
    }
    src_size -= 2;
    if src_size & 2 != 0 {
        ip -= 1;
        st2.encode(&mut bit_c, ct, src[ip] as u32);
        ip -= 1;
        st1.encode(&mut bit_c, ct, src[ip] as u32);
        bit_c.flush_bits();
    }
    while ip > 0 {
        ip -= 1;
        st2.encode(&mut bit_c, ct, src[ip] as u32);
        ip -= 1;
        st1.encode(&mut bit_c, ct, src[ip] as u32);
        ip -= 1;
        st2.encode(&mut bit_c, ct, src[ip] as u32);
        ip -= 1;
        st1.encode(&mut bit_c, ct, src[ip] as u32);
        bit_c.flush_bits();
    }
    st2.flush(&mut bit_c);
    st1.flush(&mut bit_c);
    bit_c.close()
}

/// C: FSE_getMaxNbBits
#[inline]
pub fn get_max_nb_bits(ct: &FseCTable, symbol: u32) -> u32 {
    (ct.symbol_tt[symbol as usize].delta_nb_bits + ((1 << 16) - 1)) >> 16
}

/// C: FSE_bitCost
#[inline]
pub fn bit_cost(ct: &FseCTable, table_log: u32, symbol: u32, accuracy_log: u32) -> u32 {
    let dnb = ct.symbol_tt[symbol as usize].delta_nb_bits;
    let min_nb_bits = dnb >> 16;
    let threshold = (min_nb_bits + 1) << 16;
    let table_size = 1u32 << table_log;
    let delta_from_threshold = threshold.wrapping_sub(dnb.wrapping_add(table_size));
    let normalized = (delta_from_threshold << accuracy_log) >> table_log;
    let bit_multiplier = 1u32 << accuracy_log;
    (min_nb_bits + 1) * bit_multiplier - normalized
}

/// C: FSE_readNCount (entropy_common.c)
pub fn read_ncount(
    norm: &mut [i16],
    max_symbol_ptr: &mut u32,
    table_log_ptr: &mut u32,
    header: &[u8],
) -> Res<usize> {
    let hb_size = header.len();
    if hb_size < 8 {
        let mut buffer = [0u8; 8];
        buffer[..hb_size].copy_from_slice(header);
        let count_size = read_ncount(norm, max_symbol_ptr, table_log_ptr, &buffer)?;
        if count_size > hb_size {
            return Err(ZErr::CorruptionDetected);
        }
        return Ok(count_size);
    }
    let iend = hb_size as isize;
    let rd = |p: isize| -> u32 {
        let p = p as usize;
        u32::from_le_bytes([header[p], header[p + 1], header[p + 2], header[p + 3]])
    };
    let mut ip: isize = 0;
    let mut charnum: u32 = 0;
    let max_sv1 = *max_symbol_ptr + 1;
    let mut previous0 = false;

    for v in norm[..max_sv1 as usize].iter_mut() {
        *v = 0;
    }
    let mut bit_stream = rd(ip);
    let mut nb_bits = (bit_stream & 0xF) as i32 + FSE_MIN_TABLELOG as i32;
    if nb_bits > 15 {
        return Err(ZErr::TableLogTooLarge);
    }
    bit_stream >>= 4;
    let mut bit_count: i32 = 4;
    *table_log_ptr = nb_bits as u32;
    let mut remaining: i32 = (1 << nb_bits) + 1;
    let mut threshold: i32 = 1 << nb_bits;
    nb_bits += 1;

    loop {
        if previous0 {
            let mut repeats = ((!bit_stream | 0x8000_0000).trailing_zeros() >> 1) as i32;
            while repeats >= 12 {
                charnum += 3 * 12;
                if ip <= iend - 7 {
                    ip += 3;
                } else {
                    bit_count -= (8 * (iend - 7 - ip)) as i32;
                    bit_count &= 31;
                    ip = iend - 4;
                }
                bit_stream = rd(ip) >> bit_count;
                repeats = ((!bit_stream | 0x8000_0000).trailing_zeros() >> 1) as i32;
            }
            charnum += 3 * repeats as u32;
            bit_stream >>= 2 * repeats;
            bit_count += 2 * repeats;
            charnum += bit_stream & 3;
            bit_count += 2;
            if charnum >= max_sv1 {
                break;
            }
            if ip <= iend - 7 || ip + (bit_count >> 3) as isize <= iend - 4 {
                ip += (bit_count >> 3) as isize;
                bit_count &= 7;
            } else {
                bit_count -= (8 * (iend - 4 - ip)) as i32;
                bit_count &= 31;
                ip = iend - 4;
            }
            bit_stream = rd(ip) >> bit_count;
        }
        {
            let max = (2 * threshold - 1) - remaining;
            let mut count: i32;
            if (bit_stream & (threshold as u32 - 1)) < max as u32 {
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
            norm[charnum as usize] = count as i16;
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
            if ip <= iend - 7 || ip + (bit_count >> 3) as isize <= iend - 4 {
                ip += (bit_count >> 3) as isize;
                bit_count &= 7;
            } else {
                bit_count -= (8 * (iend - 4 - ip)) as i32;
                bit_count &= 31;
                ip = iend - 4;
            }
            bit_stream = rd(ip) >> bit_count;
        }
    }
    if remaining != 1 {
        return Err(ZErr::CorruptionDetected);
    }
    if charnum > max_sv1 {
        return Err(ZErr::MaxSymbolValueTooSmall);
    }
    if bit_count > 32 {
        return Err(ZErr::CorruptionDetected);
    }
    *max_symbol_ptr = charnum - 1;
    ip += ((bit_count + 7) >> 3) as isize;
    Ok(ip as usize)
}
