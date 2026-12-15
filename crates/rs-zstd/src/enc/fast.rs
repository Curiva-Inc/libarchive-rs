//! Fast strategy. C: lib/compress/zstd_fast.c

use super::seqstore::*;
use super::window::*;

const K_SEARCH_STRENGTH: usize = 8;

/// C: ZSTD_fillHashTable
pub fn fill_hash_table(ms: &mut MatchState, end: usize, dtlm: Dtlm, tfp: TableFillPurpose) {
    let cp = *ms.cp();
    let mls = cp.min_match;
    let pre = ms.window.pre();
    let base_next = ms.next_to_update as usize;
    let iend = end.wrapping_sub(HASH_READ_SIZE);
    let fill_step = 3usize;
    let mut ip = base_next;
    let ht = &mut ms.hash_table;
    if tfp == TableFillPurpose::ForCDict {
        let h_bits = cp.hash_log + SHORT_CACHE_TAG_BITS;
        while ip + fill_step < iend.wrapping_add(2) {
            let curr = ip as u32;
            let hash_and_tag = hash_ptr(&pre, ip, h_bits, mls);
            write_tagged_index(ht, hash_and_tag, curr);
            if dtlm != Dtlm::Fast {
                for p in 1..fill_step {
                    let hash_and_tag = hash_ptr(&pre, ip + p, h_bits, mls);
                    if ht[hash_and_tag >> SHORT_CACHE_TAG_BITS] == 0 {
                        write_tagged_index(ht, hash_and_tag, curr + p as u32);
                    }
                }
            }
            ip += fill_step;
        }
    } else {
        let h_bits = cp.hash_log;
        while ip + fill_step < iend.wrapping_add(2) {
            let curr = ip as u32;
            let hash0 = hash_ptr(&pre, ip, h_bits, mls);
            ht[hash0] = curr;
            if dtlm != Dtlm::Fast {
                for p in 1..fill_step {
                    let hash = hash_ptr(&pre, ip + p, h_bits, mls);
                    if ht[hash] == 0 {
                        ht[hash] = curr + p as u32;
                    }
                }
            }
            ip += fill_step;
        }
    }
}

/// C: ZSTD_compressBlock_fast (dispatch on minMatch / targetLength).
pub fn compress_block_fast(
    ms: &mut MatchState,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    src: usize,
    size: usize,
) -> usize {
    let cp = *ms.cp();
    let has_step = cp.target_length > 1;
    let mls = match cp.min_match {
        5 => 5,
        6 => 6,
        7 => 7,
        _ => 4,
    };
    fast_nodict(ms, seq, rep, src, size, mls, has_step)
}

#[allow(clippy::too_many_arguments)]
fn fast_nodict(
    ms: &mut MatchState,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    src: usize,
    src_size: usize,
    mls: u32,
    has_step: bool,
) -> usize {
    let cp = *ms.cp();
    let hlog = cp.hash_log;
    let step_size: usize = if has_step {
        (cp.target_length + (cp.target_length == 0) as u32 + 1) as usize
    } else {
        2
    };
    let istart = src;
    let end_index = (istart + src_size) as u32;
    let dict_limit = ms.window.dict_limit;
    let loaded = ms.loaded_dict_end;
    let prefix_start_index =
        lowest_prefix_index(dict_limit, loaded, end_index, cp.window_log) as usize;
    let iend = istart + src_size;
    let ilimit = iend.saturating_sub(HASH_READ_SIZE);
    let mut anchor = istart;
    let mut ip0 = istart;
    let mut rep_offset1 = rep[0];
    let mut rep_offset2 = rep[1];
    let mut offset_saved1 = 0u32;
    let mut offset_saved2 = 0u32;
    let k_step_incr: usize = 1 << (K_SEARCH_STRENGTH - 1);
    let pre = ms.window.pre();
    let ht = &mut ms.hash_table;

    if ip0 == prefix_start_index {
        ip0 += 1;
    }
    {
        let curr = ip0 as u32;
        let window_low = lowest_prefix_index(dict_limit, loaded, curr, cp.window_log);
        let max_rep = curr.wrapping_sub(window_low);
        if rep_offset2 > max_rep {
            offset_saved2 = rep_offset2;
            rep_offset2 = 0;
        }
        if rep_offset1 > max_rep {
            offset_saved1 = rep_offset1;
            rep_offset1 = 0;
        }
    }

    'start: loop {
        let mut step = step_size;
        let mut next_step = ip0 + k_step_incr;
        let mut ip1 = ip0 + 1;
        let mut ip2 = ip0 + step;
        let mut ip3 = ip2 + 1;
        if ip3 >= ilimit {
            break 'start;
        }
        let mut hash0 = hash_ptr(&pre, ip0, hlog, mls);
        let mut hash1 = hash_ptr(&pre, ip1, hlog, mls);
        let mut idx = ht[hash0] as usize;
        let mut current0: usize;
        let mut match0: usize;
        let mut mlength: usize;
        let mut offcode: u32;
        let to_offset: bool = loop {
            let rval = pre.rd32(ip2.wrapping_sub(rep_offset1 as usize));
            current0 = ip0;
            ht[hash0] = current0 as u32;
            if pre.rd32(ip2) == rval && rep_offset1 > 0 {
                ip0 = ip2;
                match0 = ip0 - rep_offset1 as usize;
                mlength = (pre.at(ip0 - 1) == pre.at(match0 - 1)) as usize;
                ip0 -= mlength;
                match0 -= mlength;
                offcode = REPCODE1_TO_OFFBASE;
                mlength += 4;
                ht[hash1] = ip1 as u32;
                break false;
            }
            let mval = if idx >= prefix_start_index {
                pre.rd32(idx)
            } else {
                pre.rd32(ip0) ^ 1
            };
            if pre.rd32(ip0) == mval {
                ht[hash1] = ip1 as u32;
                match0 = 0;
                mlength = 0;
                offcode = 0;
                break true;
            }
            idx = ht[hash1] as usize;
            hash0 = hash1;
            hash1 = hash_ptr(&pre, ip2, hlog, mls);
            ip0 = ip1;
            ip1 = ip2;
            ip2 = ip3;
            current0 = ip0;
            ht[hash0] = current0 as u32;
            let mval = if idx >= prefix_start_index {
                pre.rd32(idx)
            } else {
                pre.rd32(ip0) ^ 1
            };
            if pre.rd32(ip0) == mval {
                if step <= 4 {
                    ht[hash1] = ip1 as u32;
                }
                match0 = 0;
                mlength = 0;
                offcode = 0;
                break true;
            }
            idx = ht[hash1] as usize;
            hash0 = hash1;
            hash1 = hash_ptr(&pre, ip2, hlog, mls);
            ip0 = ip1;
            ip1 = ip2;
            ip2 = ip0 + step;
            ip3 = ip1 + step;
            if ip2 >= next_step {
                step += 1;
                next_step += k_step_incr;
            }
            if ip3 >= ilimit {
                break 'start;
            }
        };
        if to_offset {
            match0 = idx;
            rep_offset2 = rep_offset1;
            rep_offset1 = (ip0 - match0) as u32;
            offcode = offset_to_offbase(rep_offset1);
            mlength = 4;
            while ip0 > anchor
                && match0 > prefix_start_index
                && pre.at(ip0 - 1) == pre.at(match0 - 1)
            {
                ip0 -= 1;
                match0 -= 1;
                mlength += 1;
            }
        }
        // _match
        mlength += count(&pre, ip0 + mlength, &pre, match0 + mlength, iend);
        seq.store_seq(pre.slice(anchor, ip0 - anchor), offcode, mlength);
        ip0 += mlength;
        anchor = ip0;
        if ip0 <= ilimit {
            ht[hash_ptr(&pre, current0 + 2, hlog, mls)] = (current0 + 2) as u32;
            ht[hash_ptr(&pre, ip0 - 2, hlog, mls)] = (ip0 - 2) as u32;
            if rep_offset2 > 0 {
                while ip0 <= ilimit && pre.rd32(ip0) == pre.rd32(ip0 - rep_offset2 as usize) {
                    let r_length =
                        count(&pre, ip0 + 4, &pre, ip0 + 4 - rep_offset2 as usize, iend) + 4;
                    std::mem::swap(&mut rep_offset1, &mut rep_offset2);
                    ht[hash_ptr(&pre, ip0, hlog, mls)] = ip0 as u32;
                    ip0 += r_length;
                    seq.store_seq(&[], REPCODE1_TO_OFFBASE, r_length);
                    anchor = ip0;
                }
            }
        }
    }
    // _cleanup
    offset_saved2 = if offset_saved1 != 0 && rep_offset1 != 0 {
        offset_saved1
    } else {
        offset_saved2
    };
    rep[0] = if rep_offset1 != 0 {
        rep_offset1
    } else {
        offset_saved1
    };
    rep[1] = if rep_offset2 != 0 {
        rep_offset2
    } else {
        offset_saved2
    };
    iend - anchor
}

/// C: ZSTD_compressBlock_fast_dictMatchState
pub fn compress_block_fast_dict_match_state(
    ms: &mut MatchState,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    src: usize,
    src_size: usize,
) -> usize {
    let cp = *ms.cp();
    let mls = match cp.min_match {
        5 => 5,
        6 => 6,
        7 => 7,
        _ => 4,
    };
    let hlog = cp.hash_log;
    let step_size = (cp.target_length + (cp.target_length == 0) as u32) as usize;
    let istart = src;
    let mut ip0 = istart;
    let mut ip1 = ip0 + step_size;
    let mut anchor = istart;
    let prefix_start_index = ms.window.dict_limit;
    let prefix_start = prefix_start_index as usize;
    let iend = istart + src_size;
    let ilimit = iend.saturating_sub(HASH_READ_SIZE);
    let mut offset_1 = rep[0];
    let mut offset_2 = rep[1];
    let dms_rc = ms.dict_match_state.clone().unwrap();
    let dms = &dms_rc.ms;
    let dict_cparams = *dms.cp();
    let dict_hash_table = &dms.hash_table;
    let dict_start_index = dms.window.dict_limit;
    let dict_start = dict_start_index as usize;
    let dpre = dms.window.pre();
    let dict_end = dms.window.end_index() as usize;
    let dict_index_delta = prefix_start_index.wrapping_sub(dict_end as u32);
    let dict_and_prefix_length = (istart as u32)
        .wrapping_sub(prefix_start as u32)
        .wrapping_add(dict_end as u32)
        .wrapping_sub(dict_start as u32);
    let dict_hbits = dict_cparams.hash_log + SHORT_CACHE_TAG_BITS;
    let pre = ms.window.pre();
    let ht = &mut ms.hash_table;

    if dict_and_prefix_length == 0 {
        ip0 += 1;
    }
    'outer: while ip1 <= ilimit {
        let mut hash0 = hash_ptr(&pre, ip0, hlog, mls);
        let dict_hash_and_tag0 = hash_ptr(&pre, ip0, dict_hbits, mls);
        let mut dict_match_index_and_tag =
            dict_hash_table[dict_hash_and_tag0 >> SHORT_CACHE_TAG_BITS];
        let mut dict_tags_match =
            compare_packed_tags(dict_match_index_and_tag as usize, dict_hash_and_tag0);
        let mut match_index = ht[hash0];
        let mut curr = ip0 as u32;
        let mut step = step_size;
        let k_step_incr: usize = 1 << K_SEARCH_STRENGTH;
        let mut next_step = ip0 + k_step_incr;
        let mlength: usize;
        loop {
            let match_ = match_index as usize;
            let rep_index = curr.wrapping_add(1).wrapping_sub(offset_1);
            let rep_in_dict = rep_index < prefix_start_index;
            let rep_match = if rep_in_dict {
                dpre.rd32(rep_index.wrapping_sub(dict_index_delta) as usize)
            } else {
                pre.rd32(rep_index as usize)
            };
            let hash1 = hash_ptr(&pre, ip1, hlog, mls);
            let dict_hash_and_tag1 = hash_ptr(&pre, ip1, dict_hbits, mls);
            ht[hash0] = curr;
            if prefix_start_index.wrapping_sub(1).wrapping_sub(rep_index) >= 3
                && rep_match == pre.rd32(ip0 + 1)
            {
                let ml = if rep_in_dict {
                    count_2segments(
                        &pre,
                        ip0 + 1 + 4,
                        &dpre,
                        rep_index.wrapping_sub(dict_index_delta) as usize + 4,
                        iend,
                        dict_end,
                        prefix_start,
                    )
                } else {
                    count(&pre, ip0 + 1 + 4, &pre, rep_index as usize + 4, iend)
                } + 4;
                mlength = ml;
                ip0 += 1;
                seq.store_seq(
                    pre.slice(anchor, ip0 - anchor),
                    REPCODE1_TO_OFFBASE,
                    mlength,
                );
                break;
            }
            if dict_tags_match {
                let dict_match_index = dict_match_index_and_tag >> SHORT_CACHE_TAG_BITS;
                let mut dict_match = dict_match_index as usize;
                if dict_match_index > dict_start_index
                    && dpre.rd32(dict_match) == pre.rd32(ip0)
                    && match_index <= prefix_start_index
                {
                    let offset = curr
                        .wrapping_sub(dict_match_index)
                        .wrapping_sub(dict_index_delta);
                    let mut ml = count_2segments(
                        &pre,
                        ip0 + 4,
                        &dpre,
                        dict_match + 4,
                        iend,
                        dict_end,
                        prefix_start,
                    ) + 4;
                    while ip0 > anchor
                        && dict_match > dict_start
                        && pre.at(ip0 - 1) == dpre.at(dict_match - 1)
                    {
                        ip0 -= 1;
                        dict_match -= 1;
                        ml += 1;
                    }
                    mlength = ml;
                    offset_2 = offset_1;
                    offset_1 = offset;
                    seq.store_seq(
                        pre.slice(anchor, ip0 - anchor),
                        offset_to_offbase(offset),
                        mlength,
                    );
                    break;
                }
            }
            if match_index > prefix_start_index && pre.rd32(match_) == pre.rd32(ip0) {
                let offset = (ip0 - match_) as u32;
                let mut m = match_;
                let mut ml = count(&pre, ip0 + 4, &pre, m + 4, iend) + 4;
                while ip0 > anchor && m > prefix_start && pre.at(ip0 - 1) == pre.at(m - 1) {
                    ip0 -= 1;
                    m -= 1;
                    ml += 1;
                }
                mlength = ml;
                offset_2 = offset_1;
                offset_1 = offset;
                seq.store_seq(
                    pre.slice(anchor, ip0 - anchor),
                    offset_to_offbase(offset),
                    mlength,
                );
                break;
            }
            dict_match_index_and_tag = dict_hash_table[dict_hash_and_tag1 >> SHORT_CACHE_TAG_BITS];
            dict_tags_match =
                compare_packed_tags(dict_match_index_and_tag as usize, dict_hash_and_tag1);
            match_index = ht[hash1];
            if ip1 >= next_step {
                step += 1;
                next_step += k_step_incr;
            }
            ip0 = ip1;
            ip1 += step;
            if ip1 > ilimit {
                break 'outer;
            }
            curr = ip0 as u32;
            hash0 = hash1;
        }
        ip0 += mlength;
        anchor = ip0;
        if ip0 <= ilimit {
            ht[hash_ptr(&pre, (curr + 2) as usize, hlog, mls)] = curr + 2;
            ht[hash_ptr(&pre, ip0 - 2, hlog, mls)] = (ip0 - 2) as u32;
            while ip0 <= ilimit {
                let current2 = ip0 as u32;
                let rep_index2 = current2.wrapping_sub(offset_2);
                let in_dict = rep_index2 < prefix_start_index;
                let rep_match2 = if in_dict {
                    dpre.rd32(rep_index2.wrapping_sub(dict_index_delta) as usize)
                } else {
                    pre.rd32(rep_index2 as usize)
                };
                if prefix_start_index.wrapping_sub(1).wrapping_sub(rep_index2) >= 3
                    && rep_match2 == pre.rd32(ip0)
                {
                    let rep_length2 = if in_dict {
                        count_2segments(
                            &pre,
                            ip0 + 4,
                            &dpre,
                            rep_index2.wrapping_sub(dict_index_delta) as usize + 4,
                            iend,
                            dict_end,
                            prefix_start,
                        )
                    } else {
                        count(&pre, ip0 + 4, &pre, rep_index2 as usize + 4, iend)
                    } + 4;
                    std::mem::swap(&mut offset_1, &mut offset_2);
                    seq.store_seq(&[], REPCODE1_TO_OFFBASE, rep_length2);
                    ht[hash_ptr(&pre, ip0, hlog, mls)] = current2;
                    ip0 += rep_length2;
                    anchor = ip0;
                    continue;
                }
                break;
            }
        }
        ip1 = ip0 + step_size;
    }
    rep[0] = offset_1;
    rep[1] = offset_2;
    iend - anchor
}

/// C: ZSTD_compressBlock_fast_extDict
pub fn compress_block_fast_ext_dict(
    ms: &mut MatchState,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    src: usize,
    src_size: usize,
) -> usize {
    let cp = *ms.cp();
    let mls = match cp.min_match {
        5 => 5,
        6 => 6,
        7 => 7,
        _ => 4,
    };
    let hlog = cp.hash_log;
    let step_size = (cp.target_length + (cp.target_length == 0) as u32 + 1) as usize;
    let istart = src;
    let mut anchor = istart;
    let end_index = (istart + src_size) as u32;
    let low_limit = get_lowest_match_index(ms, end_index, cp.window_log);
    let dict_start_index = low_limit;
    let dict_start = dict_start_index as usize;
    let dict_limit = ms.window.dict_limit;
    let prefix_start_index = if dict_limit < low_limit {
        low_limit
    } else {
        dict_limit
    };
    let prefix_start = prefix_start_index as usize;
    let dict_end = prefix_start;
    let iend = istart + src_size;
    let ilimit = iend.saturating_sub(8);
    let mut offset_1 = rep[0];
    let mut offset_2 = rep[1];
    let mut offset_saved1 = 0u32;
    let mut offset_saved2 = 0u32;
    let mut ip0 = istart;
    let k_step_incr: usize = 1 << (K_SEARCH_STRENGTH - 1);

    if prefix_start_index == dict_start_index {
        return compress_block_fast(ms, seq, rep, src, src_size);
    }
    {
        let curr = ip0 as u32;
        let max_rep = curr.wrapping_sub(dict_start_index);
        if offset_2 >= max_rep {
            offset_saved2 = offset_2;
            offset_2 = 0;
        }
        if offset_1 >= max_rep {
            offset_saved1 = offset_1;
            offset_1 = 0;
        }
    }
    let pre = ms.window.pre();
    let eseg = ms.window.extseg();
    let ht = &mut ms.hash_table;
    // reader choosing the segment like `idx < prefixStartIndex ? dictBase : base`
    let seg_of = |idx: usize| if idx < prefix_start { &eseg } else { &pre };

    'start: loop {
        let mut step = step_size;
        let mut next_step = ip0 + k_step_incr;
        let mut ip1 = ip0 + 1;
        let mut ip2 = ip0 + step;
        let mut ip3 = ip2 + 1;
        if ip3 >= ilimit {
            break 'start;
        }
        let mut hash0 = hash_ptr(&pre, ip0, hlog, mls);
        let mut hash1 = hash_ptr(&pre, ip1, hlog, mls);
        let mut idx = ht[hash0] as usize;
        let mut current0: usize;
        let mut match0: usize;
        let mut mlength: usize;
        let mut offcode: u32;
        let mut match_end: usize = 0;
        let to_offset: bool = loop {
            {
                let current2 = ip2 as u32;
                let rep_index = current2.wrapping_sub(offset_1);
                let rep_seg = if (rep_index as usize) < prefix_start {
                    &eseg
                } else {
                    &pre
                };
                let rval = if prefix_start_index.wrapping_sub(rep_index) >= 4 && offset_1 > 0 {
                    rep_seg.rd32(rep_index as usize)
                } else {
                    pre.rd32(ip2) ^ 1
                };
                current0 = ip0;
                ht[hash0] = current0 as u32;
                if pre.rd32(ip2) == rval {
                    ip0 = ip2;
                    match0 = rep_index as usize;
                    match_end = if rep_index < prefix_start_index {
                        dict_end
                    } else {
                        iend
                    };
                    mlength = (pre.at(ip0 - 1) == rep_seg.at(match0.wrapping_sub(1))) as usize;
                    ip0 -= mlength;
                    match0 -= mlength;
                    offcode = REPCODE1_TO_OFFBASE;
                    mlength += 4;
                    break false;
                }
            }
            {
                let mval = if idx >= dict_start {
                    seg_of(idx).rd32(idx)
                } else {
                    pre.rd32(ip0) ^ 1
                };
                if pre.rd32(ip0) == mval {
                    match0 = 0;
                    mlength = 0;
                    offcode = 0;
                    break true;
                }
            }
            idx = ht[hash1] as usize;
            hash0 = hash1;
            hash1 = hash_ptr(&pre, ip2, hlog, mls);
            ip0 = ip1;
            ip1 = ip2;
            ip2 = ip3;
            current0 = ip0;
            ht[hash0] = current0 as u32;
            {
                let mval = if idx >= dict_start {
                    seg_of(idx).rd32(idx)
                } else {
                    pre.rd32(ip0) ^ 1
                };
                if pre.rd32(ip0) == mval {
                    match0 = 0;
                    mlength = 0;
                    offcode = 0;
                    break true;
                }
            }
            idx = ht[hash1] as usize;
            hash0 = hash1;
            hash1 = hash_ptr(&pre, ip2, hlog, mls);
            ip0 = ip1;
            ip1 = ip2;
            ip2 = ip0 + step;
            ip3 = ip1 + step;
            if ip2 >= next_step {
                step += 1;
                next_step += k_step_incr;
            }
            if ip3 >= ilimit {
                break 'start;
            }
        };
        if to_offset {
            let offset = (current0 - idx) as u32;
            let in_dict = idx < prefix_start;
            let low_match_ptr = if in_dict { dict_start } else { prefix_start };
            match_end = if in_dict { dict_end } else { iend };
            match0 = idx;
            offset_2 = offset_1;
            offset_1 = offset;
            offcode = offset_to_offbase(offset);
            mlength = 4;
            let ms_seg = seg_of(idx);
            while ip0 > anchor && match0 > low_match_ptr && pre.at(ip0 - 1) == ms_seg.at(match0 - 1)
            {
                ip0 -= 1;
                match0 -= 1;
                mlength += 1;
            }
        }
        // _match
        {
            let m_in_dict = match0 < prefix_start;
            mlength += if m_in_dict {
                count_2segments(
                    &pre,
                    ip0 + mlength,
                    &eseg,
                    match0 + mlength,
                    iend,
                    match_end,
                    prefix_start,
                )
            } else {
                count_2segments(
                    &pre,
                    ip0 + mlength,
                    &pre,
                    match0 + mlength,
                    iend,
                    match_end,
                    prefix_start,
                )
            };
        }
        seq.store_seq(pre.slice(anchor, ip0 - anchor), offcode, mlength);
        ip0 += mlength;
        anchor = ip0;
        if ip1 < ip0 {
            ht[hash1] = ip1 as u32;
        }
        if ip0 <= ilimit {
            ht[hash_ptr(&pre, current0 + 2, hlog, mls)] = (current0 + 2) as u32;
            ht[hash_ptr(&pre, ip0 - 2, hlog, mls)] = (ip0 - 2) as u32;
            while ip0 <= ilimit {
                let rep_index2 = (ip0 as u32).wrapping_sub(offset_2);
                let in_dict = rep_index2 < prefix_start_index;
                let rep_seg = if in_dict { &eseg } else { &pre };
                if prefix_start_index.wrapping_sub(1).wrapping_sub(rep_index2) >= 3
                    && offset_2 > 0
                    && rep_seg.rd32(rep_index2 as usize) == pre.rd32(ip0)
                {
                    let rep_end2 = if in_dict { dict_end } else { iend };
                    let rep_length2 = count_2segments(
                        &pre,
                        ip0 + 4,
                        rep_seg,
                        rep_index2 as usize + 4,
                        iend,
                        rep_end2,
                        prefix_start,
                    ) + 4;
                    std::mem::swap(&mut offset_1, &mut offset_2);
                    seq.store_seq(&[], REPCODE1_TO_OFFBASE, rep_length2);
                    ht[hash_ptr(&pre, ip0, hlog, mls)] = ip0 as u32;
                    ip0 += rep_length2;
                    anchor = ip0;
                    continue;
                }
                break;
            }
        }
    }
    offset_saved2 = if offset_saved1 != 0 && offset_1 != 0 {
        offset_saved1
    } else {
        offset_saved2
    };
    rep[0] = if offset_1 != 0 {
        offset_1
    } else {
        offset_saved1
    };
    rep[1] = if offset_2 != 0 {
        offset_2
    } else {
        offset_saved2
    };
    iend - anchor
}
