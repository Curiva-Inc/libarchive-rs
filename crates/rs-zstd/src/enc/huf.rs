//! Huffman encoder. C: lib/compress/huf_compress.c, common/entropy_common.c (HUF_readStats)
use super::fse::{self, FseCTable};
use super::hist;
use super::util::highbit32;
use super::{Res, ZErr};

pub const HUF_TABLELOG_MAX: u32 = 12;
pub const HUF_TABLELOG_DEFAULT: u32 = 11;
pub const HUF_SYMBOLVALUE_MAX: u32 = 255;
pub const HUF_BLOCKSIZE_MAX: usize = 128 * 1024;
pub const MAX_FSE_TABLELOG_FOR_HUFF_HEADER: u32 = 6;

pub const FLAG_OPTIMAL_DEPTH: i32 = 1 << 1;
pub const FLAG_PREFER_REPEAT: i32 = 1 << 2;
pub const FLAG_SUSPECT_UNCOMPRESSIBLE: i32 = 1 << 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HufRepeat {
    None,
    Check,
    Valid,
}

/// C: HUF_CElt table, `HUF_CTABLE_SIZE_ST(255)` entries. e[0] = tableLog, e[1+s] = element.
#[derive(Clone)]
pub struct HufCTable {
    pub e: [usize; 258],
}

impl Default for HufCTable {
    fn default() -> Self {
        HufCTable { e: [0; 258] }
    }
}

#[inline]
fn get_nb_bits(elt: usize) -> usize {
    elt & 0xFF
}
#[inline]
fn get_value(elt: usize) -> usize {
    elt & !0xFFusize
}
#[inline]
fn set_nb_bits(elt: &mut usize, nb_bits: usize) {
    *elt = nb_bits;
}
#[inline]
fn set_value(elt: &mut usize, value: usize) {
    let nb_bits = get_nb_bits(*elt);
    if nb_bits > 0 {
        *elt |= value << (64 - nb_bits);
    }
}

// ---------------------------------------------------------------------------------------------
// weights compression
// ---------------------------------------------------------------------------------------------

/// C: HUF_compressWeights
fn compress_weights(dst: &mut [u8], weight_table: &[u8]) -> Res<usize> {
    let wt_size = weight_table.len();
    let mut max_symbol_value = HUF_TABLELOG_MAX;
    let mut table_log = MAX_FSE_TABLELOG_FOR_HUFF_HEADER;
    let mut count = [0u32; HUF_TABLELOG_MAX as usize + 1];
    let mut norm = [0i16; HUF_TABLELOG_MAX as usize + 1];

    if wt_size <= 1 {
        return Ok(0);
    }
    {
        let max_count = hist::count_simple(&mut count, &mut max_symbol_value, weight_table);
        if max_count as usize == wt_size {
            return Ok(1);
        }
        if max_count == 1 {
            return Ok(0);
        }
    }
    table_log = fse::optimal_table_log(table_log, wt_size, max_symbol_value);
    fse::normalize_count(
        &mut norm,
        table_log,
        &count,
        wt_size,
        max_symbol_value,
        false,
    )?;
    let mut op = 0usize;
    {
        let h_size = fse::write_ncount(&mut dst[op..], &norm, max_symbol_value, table_log)?;
        op += h_size;
    }
    let mut ct = FseCTable::new(MAX_FSE_TABLELOG_FOR_HUFF_HEADER, HUF_TABLELOG_MAX);
    fse::build_ctable(&mut ct, &norm, max_symbol_value, table_log)?;
    {
        let c_size = fse::compress_using_ctable(&mut dst[op..], weight_table, &ct);
        if c_size == 0 {
            return Ok(0);
        }
        op += c_size;
    }
    Ok(op)
}

/// C: HUF_writeCTable_wksp
pub fn write_ctable(
    dst: &mut [u8],
    ctable: &HufCTable,
    max_symbol_value: u32,
    huff_log: u32,
) -> Res<usize> {
    let max_dst_size = dst.len();
    let ct = &ctable.e[1..];
    if max_symbol_value > HUF_SYMBOLVALUE_MAX {
        return Err(ZErr::MaxSymbolValueTooLarge);
    }
    let mut bits_to_weight = [0u8; HUF_TABLELOG_MAX as usize + 1];
    for n in 1..(huff_log + 1) {
        bits_to_weight[n as usize] = (huff_log + 1 - n) as u8;
    }
    let mut huff_weight = [0u8; HUF_SYMBOLVALUE_MAX as usize];
    for n in 0..max_symbol_value as usize {
        huff_weight[n] = bits_to_weight[get_nb_bits(ct[n])];
    }

    if max_dst_size < 1 {
        return Err(ZErr::DstSizeTooSmall);
    }
    {
        let h_size = compress_weights(&mut dst[1..], &huff_weight[..max_symbol_value as usize])?;
        if h_size > 1 && h_size < (max_symbol_value as usize) / 2 {
            dst[0] = h_size as u8;
            return Ok(h_size + 1);
        }
    }
    if max_symbol_value > (256 - 128) {
        return Err(ZErr::Generic);
    }
    if ((max_symbol_value as usize + 1) / 2) + 1 > max_dst_size {
        return Err(ZErr::DstSizeTooSmall);
    }
    dst[0] = (128 + (max_symbol_value - 1)) as u8;
    huff_weight[max_symbol_value as usize] = 0;
    let mut n = 0usize;
    while n < max_symbol_value as usize {
        dst[(n / 2) + 1] = (huff_weight[n] << 4) + huff_weight[n + 1];
        n += 2;
    }
    Ok(((max_symbol_value as usize + 1) / 2) + 1)
}

// ---------------------------------------------------------------------------------------------
// reading (dictionary loading)
// ---------------------------------------------------------------------------------------------

struct BitD<'a> {
    src: &'a [u8],
    container: u64,
    bits_consumed: u32,
    ptr: usize,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum BitDStatus {
    Unfinished = 0,
    EndOfBuffer = 1,
    Completed = 2,
    Overflow = 3,
}

impl<'a> BitD<'a> {
    // C: BIT_initDStream
    fn new(src: &'a [u8]) -> Res<Self> {
        let size = src.len();
        if size < 1 {
            return Err(ZErr::SrcSizeWrong);
        }
        let mut b = BitD {
            src,
            container: 0,
            bits_consumed: 0,
            ptr: 0,
        };
        if size >= 8 {
            b.ptr = size - 8;
            b.container = u64::from_le_bytes(src[b.ptr..b.ptr + 8].try_into().unwrap());
            let last = src[size - 1];
            b.bits_consumed = if last != 0 {
                8 - highbit32(last as u32)
            } else {
                0
            };
            if last == 0 {
                return Err(ZErr::Generic);
            }
        } else {
            b.ptr = 0;
            b.container = src[0] as u64;
            for i in 1..size {
                b.container += (src[i] as u64) << (8 * i);
            }
            let last = src[size - 1];
            b.bits_consumed = if last != 0 {
                8 - highbit32(last as u32)
            } else {
                0
            };
            if last == 0 {
                return Err(ZErr::CorruptionDetected);
            }
            b.bits_consumed += (8 - size as u32) * 8;
        }
        Ok(b)
    }
    fn read_bits(&mut self, nb: u32) -> u64 {
        let start = 64u32.wrapping_sub(self.bits_consumed).wrapping_sub(nb);
        let mask = if nb == 0 { 0 } else { (1u64 << nb) - 1 };
        let v = (self.container >> (start & 63)) & mask;
        self.bits_consumed += nb;
        v
    }
    fn reload(&mut self) -> BitDStatus {
        if self.bits_consumed > 64 {
            return BitDStatus::Overflow;
        }
        if self.ptr >= 8 {
            self.ptr -= (self.bits_consumed >> 3) as usize;
            self.bits_consumed &= 7;
            self.container =
                u64::from_le_bytes(self.src[self.ptr..self.ptr + 8].try_into().unwrap());
            return BitDStatus::Unfinished;
        }
        if self.ptr == 0 {
            if self.bits_consumed < 64 {
                return BitDStatus::EndOfBuffer;
            }
            return BitDStatus::Completed;
        }
        let mut nb_bytes = (self.bits_consumed >> 3) as usize;
        let mut result = BitDStatus::Unfinished;
        if self.ptr < nb_bytes {
            nb_bytes = self.ptr;
            result = BitDStatus::EndOfBuffer;
        }
        self.ptr -= nb_bytes;
        self.bits_consumed -= (nb_bytes * 8) as u32;
        self.container = u64::from_le_bytes(self.src[self.ptr..self.ptr + 8].try_into().unwrap());
        result
    }
}

/// Minimal FSE decoder (for Huffman weights only). C: FSE_decompress_wksp_bmi2 with maxLog 6
fn fse_decompress_weights(dst: &mut [u8], cs: &[u8]) -> Res<usize> {
    let mut norm = [0i16; 256];
    let mut max_symbol_value = 255u32;
    let mut table_log = 0u32;
    let nc_size = fse::read_ncount(&mut norm, &mut max_symbol_value, &mut table_log, cs)?;
    if table_log > 6 {
        return Err(ZErr::TableLogTooLarge);
    }
    let src = &cs[nc_size..];

    // C: FSE_buildDTable_internal
    let table_size = 1usize << table_log;
    let mut sym = vec![0u8; table_size];
    let mut nb = vec![0u8; table_size];
    let mut new_state = vec![0u16; table_size];
    let mut symbol_next = [0u16; 256];
    let mut high_threshold = table_size - 1;
    for s in 0..=max_symbol_value as usize {
        if norm[s] == -1 {
            sym[high_threshold] = s as u8;
            high_threshold = high_threshold.wrapping_sub(1);
            symbol_next[s] = 1;
        } else {
            symbol_next[s] = norm[s] as u16;
        }
    }
    {
        let step = fse::fse_tablestep(table_size as u32) as usize;
        let mask = table_size - 1;
        let mut position = 0usize;
        for s in 0..=max_symbol_value as usize {
            for _ in 0..norm[s].max(0) {
                sym[position] = s as u8;
                position = (position + step) & mask;
                while position > high_threshold {
                    position = (position + step) & mask;
                }
            }
        }
        if position != 0 {
            return Err(ZErr::Generic);
        }
    }
    for u in 0..table_size {
        let s = sym[u] as usize;
        let next_state = symbol_next[s] as u32;
        symbol_next[s] = symbol_next[s].wrapping_add(1);
        let nb_bits = table_log - highbit32(next_state);
        nb[u] = nb_bits as u8;
        new_state[u] = ((next_state << nb_bits) as usize).wrapping_sub(table_size) as u16;
    }

    // C: FSE_decompress_usingDTable_generic (tail loop only; same symbol sequence)
    let mut bit_d = BitD::new(src)?;
    let mut state1 = bit_d.read_bits(table_log) as usize;
    bit_d.reload();
    let mut state2 = bit_d.read_bits(table_log) as usize;
    bit_d.reload();
    let omax = dst.len();
    let mut op = 0usize;
    macro_rules! decode {
        ($st:ident) => {{
            let nb_bits = nb[$st] as u32;
            let symbol = sym[$st];
            let low = bit_d.read_bits(nb_bits) as usize;
            $st = new_state[$st] as usize + low;
            symbol
        }};
    }
    loop {
        if op as isize > omax as isize - 2 {
            return Err(ZErr::DstSizeTooSmall);
        }
        dst[op] = decode!(state1);
        op += 1;
        if bit_d.reload() == BitDStatus::Overflow {
            dst[op] = decode!(state2);
            op += 1;
            break;
        }
        if op as isize > omax as isize - 2 {
            return Err(ZErr::DstSizeTooSmall);
        }
        dst[op] = decode!(state2);
        op += 1;
        if bit_d.reload() == BitDStatus::Overflow {
            dst[op] = decode!(state1);
            op += 1;
            break;
        }
    }
    Ok(op)
}

/// C: HUF_readStats. Returns the size consumed; fills `huff_weight`, `rank_stats`.
fn read_stats(
    huff_weight: &mut [u8],
    rank_stats: &mut [u32],
    nb_symbols: &mut u32,
    table_log_ptr: &mut u32,
    src: &[u8],
) -> Res<usize> {
    let hw_size = huff_weight.len();
    if src.is_empty() {
        return Err(ZErr::SrcSizeWrong);
    }
    let mut i_size = src[0] as usize;
    let o_size: usize;
    if i_size >= 128 {
        o_size = i_size - 127;
        i_size = (o_size + 1) / 2;
        if i_size + 1 > src.len() {
            return Err(ZErr::SrcSizeWrong);
        }
        if o_size >= hw_size {
            return Err(ZErr::CorruptionDetected);
        }
        let ip = &src[1..];
        let mut n = 0;
        while n < o_size {
            huff_weight[n] = ip[n / 2] >> 4;
            huff_weight[n + 1] = ip[n / 2] & 15;
            n += 2;
        }
    } else {
        if i_size + 1 > src.len() {
            return Err(ZErr::SrcSizeWrong);
        }
        o_size = fse_decompress_weights(&mut huff_weight[..hw_size - 1], &src[1..1 + i_size])?;
    }
    for r in rank_stats[..(HUF_TABLELOG_MAX as usize + 1)].iter_mut() {
        *r = 0;
    }
    let mut weight_total: u32 = 0;
    for n in 0..o_size {
        if huff_weight[n] as u32 > HUF_TABLELOG_MAX {
            return Err(ZErr::CorruptionDetected);
        }
        rank_stats[huff_weight[n] as usize] += 1;
        weight_total += (1u32 << huff_weight[n]) >> 1;
    }
    if weight_total == 0 {
        return Err(ZErr::CorruptionDetected);
    }
    {
        let table_log = highbit32(weight_total) + 1;
        if table_log > HUF_TABLELOG_MAX {
            return Err(ZErr::CorruptionDetected);
        }
        *table_log_ptr = table_log;
        let total = 1u32 << table_log;
        let rest = total - weight_total;
        let verif = 1u32 << highbit32(rest);
        let last_weight = highbit32(rest) + 1;
        if verif != rest {
            return Err(ZErr::CorruptionDetected);
        }
        huff_weight[o_size] = last_weight as u8;
        rank_stats[last_weight as usize] += 1;
    }
    if rank_stats[1] < 2 || (rank_stats[1] & 1) != 0 {
        return Err(ZErr::CorruptionDetected);
    }
    *nb_symbols = (o_size + 1) as u32;
    Ok(i_size + 1)
}

/// C: HUF_readCTable. Returns (consumed size, hasZeroWeights).
pub fn read_ctable(
    ctable: &mut HufCTable,
    max_symbol_value_ptr: &mut u32,
    src: &[u8],
) -> Res<(usize, bool)> {
    let mut huff_weight = [0u8; HUF_SYMBOLVALUE_MAX as usize + 1];
    let mut rank_val = [0u32; HUF_TABLELOG_MAX as usize + 1 + 4];
    let mut table_log = 0u32;
    let mut nb_symbols = 0u32;

    let read_size = read_stats(
        &mut huff_weight,
        &mut rank_val,
        &mut nb_symbols,
        &mut table_log,
        src,
    )?;
    let has_zero_weights = rank_val[0] > 0;

    if table_log > HUF_TABLELOG_MAX {
        return Err(ZErr::TableLogTooLarge);
    }
    if nb_symbols > *max_symbol_value_ptr + 1 {
        return Err(ZErr::MaxSymbolValueTooSmall);
    }
    ctable.e[0] = table_log as usize;
    {
        let mut next_rank_start = 0u32;
        for n in 1..=table_log {
            let curr = next_rank_start;
            next_rank_start += rank_val[n as usize] << (n - 1);
            rank_val[n as usize] = curr;
        }
    }
    for n in 0..nb_symbols as usize {
        let w = huff_weight[n] as u32;
        let nb = if w != 0 {
            ((table_log + 1 - w) as u8) as usize
        } else {
            0
        };
        set_nb_bits(&mut ctable.e[1 + n], nb);
    }
    {
        let mut nb_per_rank = [0u16; HUF_TABLELOG_MAX as usize + 2];
        let mut val_per_rank = [0u16; HUF_TABLELOG_MAX as usize + 2];
        for n in 0..nb_symbols as usize {
            nb_per_rank[get_nb_bits(ctable.e[1 + n])] += 1;
        }
        val_per_rank[table_log as usize + 1] = 0;
        let mut min: u16 = 0;
        let mut n = table_log;
        while n > 0 {
            val_per_rank[n as usize] = min;
            min += nb_per_rank[n as usize];
            min >>= 1;
            n -= 1;
        }
        for n in 0..nb_symbols as usize {
            let nb = get_nb_bits(ctable.e[1 + n]);
            let v = val_per_rank[nb] as usize;
            val_per_rank[nb] += 1;
            set_value(&mut ctable.e[1 + n], v);
        }
    }
    *max_symbol_value_ptr = nb_symbols - 1;
    Ok((read_size, has_zero_weights))
}

/// C: HUF_getNbBitsFromCTable
pub fn nb_bits_from_ctable(ctable: &HufCTable, symbol: u32) -> u32 {
    get_nb_bits(ctable.e[1 + symbol as usize]) as u32
}

// ---------------------------------------------------------------------------------------------
// tree building
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct NodeElt {
    count: u32,
    parent: u16,
    byte: u8,
    nb_bits: u8,
}

/// C: HUF_setMaxHeight. `h` is indexed with an offset of 1 (h[1+i] == huffNode[i]).
fn set_max_height(h: &mut [NodeElt], last_non_null: u32, target_nb_bits: u32) -> u32 {
    macro_rules! hn {
        ($i:expr) => {
            h[(($i) as isize + 1) as usize]
        };
    }
    let largest_bits = hn!(last_non_null).nb_bits as u32;
    if largest_bits <= target_nb_bits {
        return largest_bits;
    }
    let mut total_cost: i32 = 0;
    let base_cost: u32 = 1 << (largest_bits - target_nb_bits);
    let mut n = last_non_null as i32;

    while hn!(n).nb_bits as u32 > target_nb_bits {
        total_cost += base_cost as i32 - (1 << (largest_bits - hn!(n).nb_bits as u32));
        hn!(n).nb_bits = target_nb_bits as u8;
        n -= 1;
    }
    while hn!(n).nb_bits as u32 == target_nb_bits {
        n -= 1;
    }
    total_cost >>= largest_bits - target_nb_bits;

    const NO_SYMBOL: u32 = 0xF0F0F0F0;
    let mut rank_last = [NO_SYMBOL; HUF_TABLELOG_MAX as usize + 2];
    {
        let mut current_nb_bits = target_nb_bits;
        let mut pos = n;
        while pos >= 0 {
            if hn!(pos).nb_bits as u32 >= current_nb_bits {
                pos -= 1;
                continue;
            }
            current_nb_bits = hn!(pos).nb_bits as u32;
            rank_last[(target_nb_bits - current_nb_bits) as usize] = pos as u32;
            pos -= 1;
        }
    }

    while total_cost > 0 {
        let mut n_bits_to_decrease = highbit32(total_cost as u32) + 1;
        while n_bits_to_decrease > 1 {
            let high_pos = rank_last[n_bits_to_decrease as usize];
            let low_pos = rank_last[n_bits_to_decrease as usize - 1];
            if high_pos == NO_SYMBOL {
                n_bits_to_decrease -= 1;
                continue;
            }
            if low_pos == NO_SYMBOL {
                break;
            }
            let high_total = hn!(high_pos).count;
            let low_total = 2 * hn!(low_pos).count;
            if high_total <= low_total {
                break;
            }
            n_bits_to_decrease -= 1;
        }
        while n_bits_to_decrease <= HUF_TABLELOG_MAX
            && rank_last[n_bits_to_decrease as usize] == NO_SYMBOL
        {
            n_bits_to_decrease += 1;
        }
        total_cost -= 1 << (n_bits_to_decrease - 1);
        let rl = rank_last[n_bits_to_decrease as usize];
        hn!(rl).nb_bits += 1;

        if rank_last[n_bits_to_decrease as usize - 1] == NO_SYMBOL {
            rank_last[n_bits_to_decrease as usize - 1] = rank_last[n_bits_to_decrease as usize];
        }
        if rank_last[n_bits_to_decrease as usize] == 0 {
            rank_last[n_bits_to_decrease as usize] = NO_SYMBOL;
        } else {
            rank_last[n_bits_to_decrease as usize] -= 1;
            let rl2 = rank_last[n_bits_to_decrease as usize];
            if hn!(rl2).nb_bits as u32 != target_nb_bits - n_bits_to_decrease {
                rank_last[n_bits_to_decrease as usize] = NO_SYMBOL;
            }
        }
    }

    while total_cost < 0 {
        if rank_last[1] == NO_SYMBOL {
            while hn!(n).nb_bits as u32 == target_nb_bits {
                n -= 1;
            }
            hn!(n + 1).nb_bits -= 1;
            rank_last[1] = (n + 1) as u32;
            total_cost += 1;
            continue;
        }
        let r1 = rank_last[1];
        hn!(r1 + 1).nb_bits -= 1;
        rank_last[1] += 1;
        total_cost += 1;
    }
    target_nb_bits
}

#[derive(Clone, Copy, Default)]
struct RankPos {
    base: u16,
    curr: u16,
}

const RANK_POSITION_TABLE_SIZE: usize = 192;
const RANK_POSITION_MAX_COUNT_LOG: u32 = 32;
const RANK_POSITION_LOG_BUCKETS_BEGIN: u32 =
    (RANK_POSITION_TABLE_SIZE as u32 - 1) - RANK_POSITION_MAX_COUNT_LOG - 1;
// highbit32(158) == 7
const RANK_POSITION_DISTINCT_COUNT_CUTOFF: u32 = RANK_POSITION_LOG_BUCKETS_BEGIN + 7;

fn huf_get_index(count: u32) -> u32 {
    if count < RANK_POSITION_DISTINCT_COUNT_CUTOFF {
        count
    } else {
        highbit32(count) + RANK_POSITION_LOG_BUCKETS_BEGIN
    }
}

fn insertion_sort(arr: &mut [NodeElt], low: i32, high: i32) {
    let size = high - low + 1;
    let a = &mut arr[low as usize..];
    for i in 1..size {
        let key = a[i as usize];
        let mut j = i - 1;
        while j >= 0 && a[j as usize].count < key.count {
            a[(j + 1) as usize] = a[j as usize];
            j -= 1;
        }
        a[(j + 1) as usize] = key;
    }
}

fn quick_sort_partition(arr: &mut [NodeElt], low: i32, high: i32) -> i32 {
    let pivot = arr[high as usize].count;
    let mut i = low - 1;
    let mut j = low;
    while j < high {
        if arr[j as usize].count > pivot {
            i += 1;
            arr.swap(i as usize, j as usize);
        }
        j += 1;
    }
    arr.swap((i + 1) as usize, high as usize);
    i + 1
}

fn simple_quick_sort(arr: &mut [NodeElt], mut low: i32, mut high: i32) {
    const K_INSERTION_SORT_THRESHOLD: i32 = 8;
    if high - low < K_INSERTION_SORT_THRESHOLD {
        insertion_sort(arr, low, high);
        return;
    }
    while low < high {
        let idx = quick_sort_partition(arr, low, high);
        if idx - low < high - idx {
            simple_quick_sort(arr, low, idx - 1);
            low = idx + 1;
        } else {
            simple_quick_sort(arr, idx + 1, high);
            high = idx - 1;
        }
    }
}

/// C: HUF_sort. `huff_node` is the slice starting at huffNode[0].
fn huf_sort(huff_node: &mut [NodeElt], count: &[u32], max_symbol_value: u32) {
    let max_symbol_value1 = max_symbol_value + 1;
    let mut rank_position = [RankPos::default(); RANK_POSITION_TABLE_SIZE];
    for n in 0..max_symbol_value1 as usize {
        let lower_rank = huf_get_index(count[n]);
        rank_position[lower_rank as usize].base += 1;
    }
    for n in (1..RANK_POSITION_TABLE_SIZE).rev() {
        rank_position[n - 1].base += rank_position[n].base;
        rank_position[n - 1].curr = rank_position[n - 1].base;
    }
    for n in 0..max_symbol_value1 as usize {
        let c = count[n];
        let r = (huf_get_index(c) + 1) as usize;
        let pos = rank_position[r].curr as usize;
        rank_position[r].curr += 1;
        huff_node[pos].count = c;
        huff_node[pos].byte = n as u8;
    }
    for n in RANK_POSITION_DISTINCT_COUNT_CUTOFF as usize..RANK_POSITION_TABLE_SIZE - 1 {
        let bucket_size = rank_position[n].curr as i32 - rank_position[n].base as i32;
        let bucket_start_idx = rank_position[n].base as usize;
        if bucket_size > 1 {
            simple_quick_sort(&mut huff_node[bucket_start_idx..], 0, bucket_size - 1);
        }
    }
}

const STARTNODE: i32 = HUF_SYMBOLVALUE_MAX as i32 + 1;

/// C: HUF_buildTree. `h[1+i] == huffNode[i]`.
fn build_tree(h: &mut [NodeElt], max_symbol_value: u32) -> i32 {
    macro_rules! hn {
        ($i:expr) => {
            h[(($i) as isize + 1) as usize]
        };
    }
    let mut non_null_rank = max_symbol_value as i32;
    while hn!(non_null_rank).count == 0 {
        non_null_rank -= 1;
    }
    let mut low_s = non_null_rank;
    let node_root = STARTNODE + low_s - 1;
    let mut low_n = STARTNODE;
    let mut node_nb = STARTNODE;
    hn!(node_nb).count = hn!(low_s).count + hn!(low_s - 1).count;
    hn!(low_s).parent = node_nb as u16;
    hn!(low_s - 1).parent = node_nb as u16;
    node_nb += 1;
    low_s -= 2;
    for n in node_nb..=node_root {
        hn!(n).count = 1u32 << 30;
    }
    hn!(-1).count = 1u32 << 31;

    while node_nb <= node_root {
        let n1 = if hn!(low_s).count < hn!(low_n).count {
            let r = low_s;
            low_s -= 1;
            r
        } else {
            let r = low_n;
            low_n += 1;
            r
        };
        let n2 = if hn!(low_s).count < hn!(low_n).count {
            let r = low_s;
            low_s -= 1;
            r
        } else {
            let r = low_n;
            low_n += 1;
            r
        };
        hn!(node_nb).count = hn!(n1).count.wrapping_add(hn!(n2).count);
        hn!(n1).parent = node_nb as u16;
        hn!(n2).parent = node_nb as u16;
        node_nb += 1;
    }

    hn!(node_root).nb_bits = 0;
    let mut n = node_root - 1;
    while n >= STARTNODE {
        let p = hn!(n).parent as i32;
        hn!(n).nb_bits = hn!(p).nb_bits + 1;
        n -= 1;
    }
    for n in 0..=non_null_rank {
        let p = hn!(n).parent as i32;
        hn!(n).nb_bits = hn!(p).nb_bits + 1;
    }
    non_null_rank
}

/// C: HUF_buildCTableFromTree
fn build_ctable_from_tree(
    ctable: &mut HufCTable,
    h: &[NodeElt],
    non_null_rank: i32,
    max_symbol_value: u32,
    max_nb_bits: u32,
) {
    let mut nb_per_rank = [0u16; HUF_TABLELOG_MAX as usize + 1];
    let mut val_per_rank = [0u16; HUF_TABLELOG_MAX as usize + 1];
    let alphabet_size = (max_symbol_value + 1) as usize;
    for n in 0..=non_null_rank as usize {
        nb_per_rank[h[1 + n].nb_bits as usize] += 1;
    }
    {
        let mut min: u16 = 0;
        let mut n = max_nb_bits as i32;
        while n > 0 {
            val_per_rank[n as usize] = min;
            min += nb_per_rank[n as usize];
            min >>= 1;
            n -= 1;
        }
    }
    for n in 0..alphabet_size {
        let nd = h[1 + n];
        set_nb_bits(&mut ctable.e[1 + nd.byte as usize], nd.nb_bits as usize);
    }
    for n in 0..alphabet_size {
        let nb = get_nb_bits(ctable.e[1 + n]);
        let v = val_per_rank[nb] as usize;
        val_per_rank[nb] += 1;
        set_value(&mut ctable.e[1 + n], v);
    }
    ctable.e[0] = max_nb_bits as usize;
}

/// C: HUF_buildCTable_wksp. Returns maxNbBits.
pub fn build_ctable(
    ctable: &mut HufCTable,
    count: &[u32],
    max_symbol_value: u32,
    mut max_nb_bits: u32,
) -> Res<u32> {
    let mut huff_node = [NodeElt::default(); 2 * (HUF_SYMBOLVALUE_MAX as usize + 1)];
    if max_nb_bits == 0 {
        max_nb_bits = HUF_TABLELOG_DEFAULT;
    }
    if max_symbol_value > HUF_SYMBOLVALUE_MAX {
        return Err(ZErr::MaxSymbolValueTooLarge);
    }
    huf_sort(&mut huff_node[1..], count, max_symbol_value);
    let non_null_rank = build_tree(&mut huff_node, max_symbol_value);
    max_nb_bits = set_max_height(&mut huff_node, non_null_rank as u32, max_nb_bits);
    if max_nb_bits > HUF_TABLELOG_MAX {
        return Err(ZErr::Generic);
    }
    build_ctable_from_tree(
        ctable,
        &huff_node,
        non_null_rank,
        max_symbol_value,
        max_nb_bits,
    );
    Ok(max_nb_bits)
}

/// C: HUF_estimateCompressedSize
pub fn estimate_compressed_size(ctable: &HufCTable, count: &[u32], max_symbol_value: u32) -> usize {
    let mut nb_bits = 0usize;
    for s in 0..=max_symbol_value as usize {
        nb_bits += get_nb_bits(ctable.e[1 + s]) * count[s] as usize;
    }
    nb_bits >> 3
}

/// C: HUF_validateCTable
pub fn validate_ctable(ctable: &HufCTable, count: &[u32], max_symbol_value: u32) -> bool {
    let mut bad = false;
    for s in 0..=max_symbol_value as usize {
        bad |= count[s] != 0 && get_nb_bits(ctable.e[1 + s]) == 0;
    }
    !bad
}

// ---------------------------------------------------------------------------------------------
// stream encoding
// ---------------------------------------------------------------------------------------------

/// C: HUF_compress1X_usingCTable_internal_body (byte-identical output, see module docs).
/// Returns 0 when the output does not fit.
pub fn compress1x_using_ctable(dst: &mut [u8], src: &[u8], ctable: &HufCTable) -> usize {
    let dst_size = dst.len();
    if dst_size < 8 {
        return 0;
    }
    if dst_size <= 8 {
        return 0;
    }
    let ct = &ctable.e[1..];
    let mut total_bits: usize = 1; // end mark
    for &b in src {
        total_bits += get_nb_bits(ct[b as usize]);
    }
    // C: HUF_closeCStream: `ptr >= endPtr` after the final flush
    if total_bits / 8 >= dst_size - 8 {
        return 0;
    }
    let mut container: u64 = 0;
    let mut bit_pos: u32 = 0;
    let mut op = 0usize;
    let mut push = |nb: u32, val: u64, container: &mut u64, bit_pos: &mut u32, dst: &mut [u8]| {
        *container |= val << *bit_pos;
        *bit_pos += nb;
        while *bit_pos >= 8 {
            dst[op] = *container as u8;
            op += 1;
            *container >>= 8;
            *bit_pos -= 8;
        }
    };
    for &b in src.iter().rev() {
        let elt = ct[b as usize];
        let nb = get_nb_bits(elt) as u32;
        if nb == 0 {
            continue;
        }
        let val = (get_value(elt) >> (64 - nb)) as u64;
        push(nb, val, &mut container, &mut bit_pos, dst);
    }
    push(1, 1, &mut container, &mut bit_pos, dst);
    if bit_pos > 0 {
        dst[op] = container as u8;
        op += 1;
    }
    op
}

/// C: HUF_compress4X_usingCTable_internal
pub fn compress4x_using_ctable(dst: &mut [u8], src: &[u8], ctable: &HufCTable) -> usize {
    let dst_size = dst.len();
    let src_size = src.len();
    let segment_size = (src_size + 3) / 4;
    if dst_size < 6 + 1 + 1 + 1 + 8 {
        return 0;
    }
    if src_size < 12 {
        return 0;
    }
    let mut op = 6usize;
    let mut ip = 0usize;
    for seg in 0..4 {
        let len = if seg < 3 { segment_size } else { src_size - ip };
        let c_size = compress1x_using_ctable(&mut dst[op..], &src[ip..ip + len], ctable);
        if c_size == 0 || c_size > 65535 {
            return 0;
        }
        if seg < 3 {
            dst[seg * 2] = c_size as u8;
            dst[seg * 2 + 1] = (c_size >> 8) as u8;
        }
        op += c_size;
        ip += len;
    }
    op
}

fn compress_ctable_internal(
    dst: &mut [u8],
    op: usize,
    src: &[u8],
    four_streams: bool,
    ctable: &HufCTable,
) -> usize {
    let c_size = if !four_streams {
        compress1x_using_ctable(&mut dst[op..], src, ctable)
    } else {
        compress4x_using_ctable(&mut dst[op..], src, ctable)
    };
    if c_size == 0 {
        return 0;
    }
    let new_op = op + c_size;
    if new_op >= src.len().wrapping_sub(1) {
        return 0;
    }
    new_op
}

const SUSPECT_INCOMPRESSIBLE_SAMPLE_SIZE: usize = 4096;
const SUSPECT_INCOMPRESSIBLE_SAMPLE_RATIO: usize = 10;

fn cardinality(count: &[u32], max_symbol_value: u32) -> u32 {
    let mut c = 0;
    for i in 0..=max_symbol_value as usize {
        if count[i] != 0 {
            c += 1;
        }
    }
    c
}

/// C: HUF_optimalTableLog
pub fn optimal_table_log(
    max_table_log: u32,
    src_size: usize,
    max_symbol_value: u32,
    table: &mut HufCTable,
    count: &[u32],
    flags: i32,
) -> u32 {
    if flags & FLAG_OPTIMAL_DEPTH == 0 {
        return fse::optimal_table_log_internal(max_table_log, src_size, max_symbol_value, 1);
    }
    let mut dst = vec![0u8; 8 * 1024 + 512];
    let symbol_cardinality = cardinality(count, max_symbol_value);
    let min_table_log = highbit32(symbol_cardinality) + 1;
    let mut opt_size: usize = usize::MAX - 1;
    let mut opt_log = max_table_log;
    let mut opt_log_guess = min_table_log;
    while opt_log_guess <= max_table_log {
        let max_bits = match build_ctable(table, count, max_symbol_value, opt_log_guess) {
            Ok(m) => m,
            Err(_) => {
                opt_log_guess += 1;
                continue;
            }
        };
        if max_bits < opt_log_guess && opt_log_guess > min_table_log {
            break;
        }
        let h_size = match write_ctable(&mut dst, table, max_symbol_value, max_bits) {
            Ok(h) => h,
            Err(_) => {
                opt_log_guess += 1;
                continue;
            }
        };
        let new_size = estimate_compressed_size(table, count, max_symbol_value) + h_size;
        if new_size > opt_size.wrapping_add(1) {
            break;
        }
        if new_size < opt_size {
            opt_size = new_size;
            opt_log = opt_log_guess;
        }
        opt_log_guess += 1;
    }
    opt_log
}

/// C: HUF_compress_internal / HUF_compress{1,4}X_repeat.
/// `dst` is the whole output area; returns the compressed size (0 = not compressible, 1 = RLE).
pub fn compress_repeat(
    dst: &mut [u8],
    src: &[u8],
    mut max_symbol_value: u32,
    mut huff_log: u32,
    four_streams: bool,
    old_huf_table: &mut HufCTable,
    repeat: &mut HufRepeat,
    flags: i32,
) -> Res<usize> {
    let src_size = src.len();
    let dst_size = dst.len();
    let mut op = 0usize;
    let mut count = [0u32; 256];

    if src_size == 0 {
        return Ok(0);
    }
    if dst_size == 0 {
        return Ok(0);
    }
    if src_size > HUF_BLOCKSIZE_MAX {
        return Err(ZErr::SrcSizeWrong);
    }
    if huff_log > HUF_TABLELOG_MAX {
        return Err(ZErr::TableLogTooLarge);
    }
    if max_symbol_value > HUF_SYMBOLVALUE_MAX {
        return Err(ZErr::MaxSymbolValueTooLarge);
    }
    if max_symbol_value == 0 {
        max_symbol_value = HUF_SYMBOLVALUE_MAX;
    }
    if huff_log == 0 {
        huff_log = HUF_TABLELOG_DEFAULT;
    }

    if flags & FLAG_PREFER_REPEAT != 0 && *repeat == HufRepeat::Valid {
        return Ok(compress_ctable_internal(
            dst,
            op,
            src,
            four_streams,
            old_huf_table,
        ));
    }

    if flags & FLAG_SUSPECT_UNCOMPRESSIBLE != 0
        && src_size >= SUSPECT_INCOMPRESSIBLE_SAMPLE_SIZE * SUSPECT_INCOMPRESSIBLE_SAMPLE_RATIO
    {
        let mut largest_total = 0usize;
        {
            let mut m = max_symbol_value;
            largest_total += hist::count_simple(
                &mut count,
                &mut m,
                &src[..SUSPECT_INCOMPRESSIBLE_SAMPLE_SIZE],
            ) as usize;
        }
        {
            let mut m = max_symbol_value;
            largest_total += hist::count_simple(
                &mut count,
                &mut m,
                &src[src_size - SUSPECT_INCOMPRESSIBLE_SAMPLE_SIZE..],
            ) as usize;
        }
        if largest_total <= ((2 * SUSPECT_INCOMPRESSIBLE_SAMPLE_SIZE) >> 7) + 4 {
            return Ok(0);
        }
    }

    {
        let largest = hist::count_wksp(&mut count, &mut max_symbol_value, src)?;
        if largest == src_size {
            dst[0] = src[0];
            return Ok(1);
        }
        if largest <= (src_size >> 7) + 4 {
            return Ok(0);
        }
    }

    if *repeat == HufRepeat::Check && !validate_ctable(old_huf_table, &count, max_symbol_value) {
        *repeat = HufRepeat::None;
    }
    if flags & FLAG_PREFER_REPEAT != 0 && *repeat != HufRepeat::None {
        return Ok(compress_ctable_internal(
            dst,
            op,
            src,
            four_streams,
            old_huf_table,
        ));
    }

    let mut table = HufCTable::default();
    huff_log = optimal_table_log(
        huff_log,
        src_size,
        max_symbol_value,
        &mut table,
        &count,
        flags,
    );
    {
        let max_bits = build_ctable(&mut table, &count, max_symbol_value, huff_log)?;
        huff_log = max_bits;
    }
    // zero unused symbols
    {
        let ctable_size = max_symbol_value as usize + 2;
        for e in table.e[ctable_size..].iter_mut() {
            *e = 0;
        }
    }

    {
        let h_size = write_ctable(dst, &table, max_symbol_value, huff_log)?;
        if *repeat != HufRepeat::None {
            let old_size = estimate_compressed_size(old_huf_table, &count, max_symbol_value);
            let new_size = estimate_compressed_size(&table, &count, max_symbol_value);
            if old_size <= h_size + new_size || h_size + 12 >= src_size {
                return Ok(compress_ctable_internal(
                    dst,
                    op,
                    src,
                    four_streams,
                    old_huf_table,
                ));
            }
        }
        if h_size + 12 >= src_size {
            return Ok(0);
        }
        op += h_size;
        *repeat = HufRepeat::None;
        *old_huf_table = table.clone();
    }
    Ok(compress_ctable_internal(dst, op, src, four_streams, &table))
}
