//! Double-fast strategy. C: lib/compress/zstd_double_fast.c

use super::seqstore::*;
use super::window::*;

const K_SEARCH_STRENGTH: usize = 8;

/// C: ZSTD_fillDoubleHashTable
pub fn fill_double_hash_table(ms: &mut MatchState, end: usize, dtlm: Dtlm, tfp: TableFillPurpose) {
    let cp = *ms.cp();
    let mls = cp.min_match;
    let pre = ms.window.pre();
    let for_cdict = tfp == TableFillPurpose::ForCDict;
    let (h_bits_l, h_bits_s) = if for_cdict {
        (
            cp.hash_log + SHORT_CACHE_TAG_BITS,
            cp.chain_log + SHORT_CACHE_TAG_BITS,
        )
    } else {
        (cp.hash_log, cp.chain_log)
    };
    let hash_large = &mut ms.hash_table;
    let hash_small = &mut ms.chain_table;
    let mut ip = ms.next_to_update as usize;
    let iend = end.wrapping_sub(HASH_READ_SIZE);
    const FILL_STEP: usize = 3;
    while ip + FILL_STEP - 1 <= iend {
        let curr = ip as u32;
        for i in 0..FILL_STEP {
            let sm = hash_ptr(&pre, ip + i, h_bits_s, mls);
            let lg = hash_ptr(&pre, ip + i, h_bits_l, 8);
            if for_cdict {
                if i == 0 {
                    write_tagged_index(hash_small, sm, curr + i as u32);
                }
                if i == 0 || hash_large[lg >> SHORT_CACHE_TAG_BITS] == 0 {
                    write_tagged_index(hash_large, lg, curr + i as u32);
                }
            } else {
                if i == 0 {
                    hash_small[sm] = curr + i as u32;
                }
                if i == 0 || hash_large[lg] == 0 {
                    hash_large[lg] = curr + i as u32;
                }
            }
            if dtlm == Dtlm::Fast {
                break;
            }
        }
        ip += FILL_STEP;
    }
}

/// C: ZSTD_compressBlock_doubleFast[_dictMatchState|_extDict]
pub fn compress_block(
    ms: &mut MatchState,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    dm: DictMode,
    src: usize,
    src_size: usize,
) -> usize {
    let mls = match ms.cp().min_match {
        5 => 5,
        6 => 6,
        7 => 7,
        _ => 4,
    };
    match dm {
        DictMode::NoDict => no_dict(ms, seq, rep, src, src_size, mls),
        DictMode::DictMatchState => dict_match_state(ms, seq, rep, src, src_size, mls),
        _ => ext_dict(ms, seq, rep, src, src_size, mls),
    }
}

enum Found {
    Stored(usize),
    Match { offset: u32, mlength: usize },
}

/// C: ZSTD_compressBlock_doubleFast_noDict_generic
fn no_dict(
    ms: &mut MatchState,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    src: usize,
    src_size: usize,
    mls: u32,
) -> usize {
    let cp = *ms.cp();
    let h_bits_l = cp.hash_log;
    let h_bits_s = cp.chain_log;
    let istart = src;
    let mut anchor = istart;
    let end_index = (istart + src_size) as u32;
    let pli = lowest_prefix_index(
        ms.window.dict_limit,
        ms.loaded_dict_end,
        end_index,
        cp.window_log,
    );
    let prefix_lowest = pli as usize;
    let iend = istart + src_size;
    let ilimit = iend.saturating_sub(HASH_READ_SIZE);
    let mut offset_1 = rep[0];
    let mut offset_2 = rep[1];
    let mut offset_saved1 = 0u32;
    let mut offset_saved2 = 0u32;
    let k_step_incr: usize = 1 << K_SEARCH_STRENGTH;
    let pre = ms.window.pre();
    let hash_long = &mut ms.hash_table;
    let hash_small = &mut ms.chain_table;
    let mut ip = istart;
    ip += (ip == prefix_lowest) as usize;
    {
        let current = ip as u32;
        let window_low = lowest_prefix_index(
            ms.window.dict_limit,
            ms.loaded_dict_end,
            current,
            cp.window_log,
        );
        let max_rep = current.wrapping_sub(window_low);
        if offset_2 > max_rep {
            offset_saved2 = offset_2;
            offset_2 = 0;
        }
        if offset_1 > max_rep {
            offset_saved1 = offset_1;
            offset_1 = 0;
        }
    }
    'outer: loop {
        let mut step = 1usize;
        let mut next_step = ip + k_step_incr;
        let mut ip1 = ip + step;
        if ip1 > ilimit {
            break 'outer;
        }
        let mut hl0 = hash_ptr(&pre, ip, h_bits_l, 8);
        let mut idxl0 = hash_long[hl0] as usize;
        let mut hl1: usize = 0;
        let curr: u32;
        let found: Found = loop {
            let c = ip as u32;
            let hs0 = hash_ptr(&pre, ip, h_bits_s, mls);
            let idxs0 = hash_small[hs0] as usize;
            hash_long[hl0] = c;
            hash_small[hs0] = c;
            if offset_1 > 0
                && pre.rd32(ip.wrapping_add(1).wrapping_sub(offset_1 as usize)) == pre.rd32(ip + 1)
            {
                let ml = count(
                    &pre,
                    ip + 1 + 4,
                    &pre,
                    (ip + 1 + 4).wrapping_sub(offset_1 as usize),
                    iend,
                ) + 4;
                ip += 1;
                seq.store_seq(pre.slice(anchor, ip - anchor), REPCODE1_TO_OFFBASE, ml);
                curr = c;
                break Found::Stored(ml);
            }
            hl1 = hash_ptr(&pre, ip1, h_bits_l, 8);
            if idxl0 > pli as usize && pre.rd64(idxl0) == pre.rd64(ip) {
                let mut ml = count(&pre, ip + 8, &pre, idxl0 + 8, iend) + 8;
                let offset = (ip - idxl0) as u32;
                let mut m = idxl0;
                while ip > anchor && m > prefix_lowest && pre.at(ip - 1) == pre.at(m - 1) {
                    ip -= 1;
                    m -= 1;
                    ml += 1;
                }
                curr = c;
                break Found::Match {
                    offset,
                    mlength: ml,
                };
            }
            let idxl1 = hash_long[hl1] as usize;
            if idxs0 > pli as usize && pre.rd32(idxs0) == pre.rd32(ip) {
                // _search_next_long
                curr = c;
                if idxl1 > pli as usize && pre.rd64(idxl1) == pre.rd64(ip1) {
                    ip = ip1;
                    let mut ml = count(&pre, ip + 8, &pre, idxl1 + 8, iend) + 8;
                    let offset = (ip - idxl1) as u32;
                    let mut m = idxl1;
                    while ip > anchor && m > prefix_lowest && pre.at(ip - 1) == pre.at(m - 1) {
                        ip -= 1;
                        m -= 1;
                        ml += 1;
                    }
                    break Found::Match {
                        offset,
                        mlength: ml,
                    };
                }
                let mut ml = count(&pre, ip + 4, &pre, idxs0 + 4, iend) + 4;
                let offset = (ip - idxs0) as u32;
                let mut m = idxs0;
                while ip > anchor && m > prefix_lowest && pre.at(ip - 1) == pre.at(m - 1) {
                    ip -= 1;
                    m -= 1;
                    ml += 1;
                }
                break Found::Match {
                    offset,
                    mlength: ml,
                };
            }
            if ip1 >= next_step {
                step += 1;
                next_step += k_step_incr;
            }
            ip = ip1;
            ip1 += step;
            hl0 = hl1;
            idxl0 = idxl1;
            if ip1 > ilimit {
                break 'outer;
            }
        };
        let mlength = match found {
            Found::Stored(ml) => ml,
            Found::Match { offset, mlength } => {
                offset_2 = offset_1;
                offset_1 = offset;
                if step < 4 {
                    hash_long[hl1] = ip1 as u32;
                }
                seq.store_seq(
                    pre.slice(anchor, ip - anchor),
                    offset_to_offbase(offset),
                    mlength,
                );
                mlength
            }
        };
        // _match_stored
        ip += mlength;
        anchor = ip;
        if ip <= ilimit {
            let index_to_insert = curr.wrapping_add(2);
            hash_long[hash_ptr(&pre, index_to_insert as usize, h_bits_l, 8)] = index_to_insert;
            hash_long[hash_ptr(&pre, ip - 2, h_bits_l, 8)] = (ip - 2) as u32;
            hash_small[hash_ptr(&pre, index_to_insert as usize, h_bits_s, mls)] = index_to_insert;
            hash_small[hash_ptr(&pre, ip - 1, h_bits_s, mls)] = (ip - 1) as u32;
            while ip <= ilimit
                && offset_2 > 0
                && pre.rd32(ip) == pre.rd32(ip.wrapping_sub(offset_2 as usize))
            {
                let r_length = count(
                    &pre,
                    ip + 4,
                    &pre,
                    (ip + 4).wrapping_sub(offset_2 as usize),
                    iend,
                ) + 4;
                std::mem::swap(&mut offset_1, &mut offset_2);
                hash_small[hash_ptr(&pre, ip, h_bits_s, mls)] = ip as u32;
                hash_long[hash_ptr(&pre, ip, h_bits_l, 8)] = ip as u32;
                seq.store_seq(&[], REPCODE1_TO_OFFBASE, r_length);
                ip += r_length;
                anchor = ip;
            }
        }
    }
    // _cleanup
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

/// C: ZSTD_compressBlock_doubleFast_dictMatchState_generic
fn dict_match_state(
    ms: &mut MatchState,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    src: usize,
    src_size: usize,
    mls: u32,
) -> usize {
    let cp = *ms.cp();
    let h_bits_l = cp.hash_log;
    let h_bits_s = cp.chain_log;
    let istart = src;
    let mut ip = istart;
    let mut anchor = istart;
    let end_index = (istart + src_size) as u32;
    let pli = lowest_prefix_index(
        ms.window.dict_limit,
        ms.loaded_dict_end,
        end_index,
        cp.window_log,
    );
    let prefix_lowest = pli as usize;
    let iend = istart + src_size;
    let ilimit = iend.saturating_sub(HASH_READ_SIZE);
    let mut offset_1 = rep[0];
    let mut offset_2 = rep[1];
    let dms_rc = ms.dict_match_state.clone().unwrap();
    let dms = &dms_rc.ms;
    let dict_cp = *dms.cp();
    let dict_hash_long = &dms.hash_table;
    let dict_hash_small = &dms.chain_table;
    let dict_start = dms.window.dict_limit as usize;
    let dpre = dms.window.pre();
    let dict_end = dms.window.end_index() as usize;
    let dict_index_delta = pli.wrapping_sub(dict_end as u32);
    let dict_hbits_l = dict_cp.hash_log + SHORT_CACHE_TAG_BITS;
    let dict_hbits_s = dict_cp.chain_log + SHORT_CACHE_TAG_BITS;
    let dict_and_prefix_length = ((ip as u32).wrapping_sub(prefix_lowest as u32))
        .wrapping_add((dict_end - dict_start) as u32);
    let pre = ms.window.pre();
    let hash_long = &mut ms.hash_table;
    let hash_small = &mut ms.chain_table;
    ip += (dict_and_prefix_length == 0) as usize;
    while ip < ilimit {
        let h2 = hash_ptr(&pre, ip, h_bits_l, 8);
        let h = hash_ptr(&pre, ip, h_bits_s, mls);
        let dict_hash_and_tag_l = hash_ptr(&pre, ip, dict_hbits_l, 8);
        let dict_hash_and_tag_s = hash_ptr(&pre, ip, dict_hbits_s, mls);
        let dict_match_index_and_tag_l =
            dict_hash_long[dict_hash_and_tag_l >> SHORT_CACHE_TAG_BITS];
        let dict_match_index_and_tag_s =
            dict_hash_small[dict_hash_and_tag_s >> SHORT_CACHE_TAG_BITS];
        let dict_tags_match_l =
            compare_packed_tags(dict_match_index_and_tag_l as usize, dict_hash_and_tag_l);
        let dict_tags_match_s =
            compare_packed_tags(dict_match_index_and_tag_s as usize, dict_hash_and_tag_s);
        let curr = ip as u32;
        let match_index_l = hash_long[h2];
        let mut match_index_s = hash_small[h];
        let rep_index = curr.wrapping_add(1).wrapping_sub(offset_1);
        hash_long[h2] = curr;
        hash_small[h] = curr;

        let mlength: usize;
        let mut offset: u32 = 0;
        // 0 = fell through (no match), 1 = _search_next_long, 2 = _match_found, 3 = _match_stored
        let mut state = 0u8;
        let mut mlen = 0usize;

        // check repcode
        if pli.wrapping_sub(1).wrapping_sub(rep_index) >= 3 {
            let (rep_match, rep_in_dict) = if rep_index < pli {
                (
                    dpre.rd32(rep_index.wrapping_sub(dict_index_delta) as usize),
                    true,
                )
            } else {
                (pre.rd32(rep_index as usize), false)
            };
            if rep_match == pre.rd32(ip + 1) {
                mlen = if rep_in_dict {
                    count_2segments(
                        &pre,
                        ip + 1 + 4,
                        &dpre,
                        rep_index.wrapping_sub(dict_index_delta) as usize + 4,
                        iend,
                        dict_end,
                        prefix_lowest,
                    )
                } else {
                    count(&pre, ip + 1 + 4, &pre, rep_index as usize + 4, iend)
                } + 4;
                ip += 1;
                seq.store_seq(pre.slice(anchor, ip - anchor), REPCODE1_TO_OFFBASE, mlen);
                state = 3;
            }
        }
        if state == 0 {
            if match_index_l > pli {
                let m = match_index_l as usize;
                if pre.rd64(m) == pre.rd64(ip) {
                    mlen = count(&pre, ip + 8, &pre, m + 8, iend) + 8;
                    offset = (ip - m) as u32;
                    let mut mm = m;
                    while ip > anchor && mm > prefix_lowest && pre.at(ip - 1) == pre.at(mm - 1) {
                        ip -= 1;
                        mm -= 1;
                        mlen += 1;
                    }
                    state = 2;
                }
            } else if dict_tags_match_l {
                let dmi_l = (dict_match_index_and_tag_l >> SHORT_CACHE_TAG_BITS) as usize;
                if dmi_l > dict_start && dpre.rd64(dmi_l) == pre.rd64(ip) {
                    mlen = count_2segments(
                        &pre,
                        ip + 8,
                        &dpre,
                        dmi_l + 8,
                        iend,
                        dict_end,
                        prefix_lowest,
                    ) + 8;
                    offset = curr
                        .wrapping_sub(dmi_l as u32)
                        .wrapping_sub(dict_index_delta);
                    let mut mm = dmi_l;
                    while ip > anchor && mm > dict_start && pre.at(ip - 1) == dpre.at(mm - 1) {
                        ip -= 1;
                        mm -= 1;
                        mlen += 1;
                    }
                    state = 2;
                }
            }
        }
        let mut match_s: usize = match_index_s as usize; // pointer in base (or dict) space
        if state == 0 {
            if match_index_s > pli {
                if pre.rd32(match_s) == pre.rd32(ip) {
                    state = 1;
                }
            } else if dict_tags_match_s {
                let dmi_s = dict_match_index_and_tag_s >> SHORT_CACHE_TAG_BITS;
                match_s = dmi_s as usize;
                match_index_s = dmi_s.wrapping_add(dict_index_delta);
                if match_s > dict_start && dpre.rd32(match_s) == pre.rd32(ip) {
                    state = 1;
                }
            }
            if state == 0 {
                ip += ((ip - anchor) >> K_SEARCH_STRENGTH) + 1;
                continue;
            }
        }
        if state == 1 {
            // _search_next_long
            let hl3 = hash_ptr(&pre, ip + 1, h_bits_l, 8);
            let dict_hash_and_tag_l3 = hash_ptr(&pre, ip + 1, dict_hbits_l, 8);
            let match_index_l3 = hash_long[hl3];
            let dict_match_index_and_tag_l3 =
                dict_hash_long[dict_hash_and_tag_l3 >> SHORT_CACHE_TAG_BITS];
            let dict_tags_match_l3 =
                compare_packed_tags(dict_match_index_and_tag_l3 as usize, dict_hash_and_tag_l3);
            hash_long[hl3] = curr.wrapping_add(1);
            if match_index_l3 > pli {
                let m3 = match_index_l3 as usize;
                if pre.rd64(m3) == pre.rd64(ip + 1) {
                    mlen = count(&pre, ip + 9, &pre, m3 + 8, iend) + 8;
                    ip += 1;
                    offset = (ip - m3) as u32;
                    let mut mm = m3;
                    while ip > anchor && mm > prefix_lowest && pre.at(ip - 1) == pre.at(mm - 1) {
                        ip -= 1;
                        mm -= 1;
                        mlen += 1;
                    }
                    state = 2;
                }
            } else if dict_tags_match_l3 {
                let dmi_l3 = (dict_match_index_and_tag_l3 >> SHORT_CACHE_TAG_BITS) as usize;
                if dmi_l3 > dict_start && dpre.rd64(dmi_l3) == pre.rd64(ip + 1) {
                    mlen = count_2segments(
                        &pre,
                        ip + 1 + 8,
                        &dpre,
                        dmi_l3 + 8,
                        iend,
                        dict_end,
                        prefix_lowest,
                    ) + 8;
                    ip += 1;
                    offset = curr
                        .wrapping_add(1)
                        .wrapping_sub(dmi_l3 as u32)
                        .wrapping_sub(dict_index_delta);
                    let mut mm = dmi_l3;
                    while ip > anchor && mm > dict_start && pre.at(ip - 1) == dpre.at(mm - 1) {
                        ip -= 1;
                        mm -= 1;
                        mlen += 1;
                    }
                    state = 2;
                }
            }
            if state == 1 {
                // explore the short match
                if match_index_s < pli {
                    mlen = count_2segments(
                        &pre,
                        ip + 4,
                        &dpre,
                        match_s + 4,
                        iend,
                        dict_end,
                        prefix_lowest,
                    ) + 4;
                    offset = curr.wrapping_sub(match_index_s);
                    while ip > anchor
                        && match_s > dict_start
                        && pre.at(ip - 1) == dpre.at(match_s - 1)
                    {
                        ip -= 1;
                        match_s -= 1;
                        mlen += 1;
                    }
                } else {
                    mlen = count(&pre, ip + 4, &pre, match_s + 4, iend) + 4;
                    offset = (ip - match_s) as u32;
                    while ip > anchor
                        && match_s > prefix_lowest
                        && pre.at(ip - 1) == pre.at(match_s - 1)
                    {
                        ip -= 1;
                        match_s -= 1;
                        mlen += 1;
                    }
                }
                state = 2;
            }
        }
        if state == 2 {
            offset_2 = offset_1;
            offset_1 = offset;
            seq.store_seq(
                pre.slice(anchor, ip - anchor),
                offset_to_offbase(offset),
                mlen,
            );
        }
        mlength = mlen;
        // _match_stored
        ip += mlength;
        anchor = ip;
        if ip <= ilimit {
            let index_to_insert = curr.wrapping_add(2);
            hash_long[hash_ptr(&pre, index_to_insert as usize, h_bits_l, 8)] = index_to_insert;
            hash_long[hash_ptr(&pre, ip - 2, h_bits_l, 8)] = (ip - 2) as u32;
            hash_small[hash_ptr(&pre, index_to_insert as usize, h_bits_s, mls)] = index_to_insert;
            hash_small[hash_ptr(&pre, ip - 1, h_bits_s, mls)] = (ip - 1) as u32;
            while ip <= ilimit {
                let current2 = ip as u32;
                let rep_index2 = current2.wrapping_sub(offset_2);
                if pli.wrapping_sub(1).wrapping_sub(rep_index2) >= 3 {
                    let in_dict = rep_index2 < pli;
                    let rep_match2 = if in_dict {
                        dpre.rd32(rep_index2.wrapping_sub(dict_index_delta) as usize)
                    } else {
                        pre.rd32(rep_index2 as usize)
                    };
                    if rep_match2 == pre.rd32(ip) {
                        let rep_length2 = if in_dict {
                            count_2segments(
                                &pre,
                                ip + 4,
                                &dpre,
                                rep_index2.wrapping_sub(dict_index_delta) as usize + 4,
                                iend,
                                dict_end,
                                prefix_lowest,
                            )
                        } else {
                            count(&pre, ip + 4, &pre, rep_index2 as usize + 4, iend)
                        } + 4;
                        std::mem::swap(&mut offset_1, &mut offset_2);
                        seq.store_seq(&[], REPCODE1_TO_OFFBASE, rep_length2);
                        hash_small[hash_ptr(&pre, ip, h_bits_s, mls)] = current2;
                        hash_long[hash_ptr(&pre, ip, h_bits_l, 8)] = current2;
                        ip += rep_length2;
                        anchor = ip;
                        continue;
                    }
                }
                break;
            }
        }
    }
    rep[0] = offset_1;
    rep[1] = offset_2;
    iend - anchor
}

/// C: ZSTD_compressBlock_doubleFast_extDict_generic
fn ext_dict(
    ms: &mut MatchState,
    seq: &mut SeqStore,
    rep: &mut [u32; 3],
    src: usize,
    src_size: usize,
    mls: u32,
) -> usize {
    let cp = *ms.cp();
    let h_bits_l = cp.hash_log;
    let h_bits_s = cp.chain_log;
    let istart = src;
    let mut ip = istart;
    let mut anchor = istart;
    let iend = istart + src_size;
    let ilimit = iend.saturating_sub(8);
    let end_index = (istart + src_size) as u32;
    let low_limit = get_lowest_match_index(ms, end_index, cp.window_log);
    let dict_start_index = low_limit;
    let dict_start = dict_start_index as usize;
    let dict_limit = ms.window.dict_limit;
    let prefix_start_index = if dict_limit > low_limit {
        dict_limit
    } else {
        low_limit
    };
    let psi = prefix_start_index as usize;
    let dict_end = psi;
    let mut offset_1 = rep[0];
    let mut offset_2 = rep[1];
    if prefix_start_index == dict_start_index {
        return compress_block(ms, seq, rep, DictMode::NoDict, src, src_size);
    }
    let pre = ms.window.pre();
    let eseg = ms.window.extseg();
    let hash_long = &mut ms.hash_table;
    let hash_small = &mut ms.chain_table;
    let seg_of = |idx: usize| if idx < psi { &eseg } else { &pre };
    while ip < ilimit {
        let h_small = hash_ptr(&pre, ip, h_bits_s, mls);
        let match_index = hash_small[h_small];
        let h_long = hash_ptr(&pre, ip, h_bits_l, 8);
        let match_long_index = hash_long[h_long];
        let curr = ip as u32;
        let rep_index = curr.wrapping_add(1).wrapping_sub(offset_1);
        hash_small[h_small] = curr;
        hash_long[h_long] = curr;
        let mlength: usize;
        let mut done = false;
        let mut mlen = 0usize;
        if (prefix_start_index.wrapping_sub(1).wrapping_sub(rep_index) >= 3)
            && (offset_1 <= curr.wrapping_add(1).wrapping_sub(dict_start_index))
            && seg_of(rep_index as usize).rd32(rep_index as usize) == pre.rd32(ip + 1)
        {
            let rep_end = if rep_index < prefix_start_index {
                dict_end
            } else {
                iend
            };
            mlen = count_2segments(
                &pre,
                ip + 1 + 4,
                seg_of(rep_index as usize),
                rep_index as usize + 4,
                iend,
                rep_end,
                psi,
            ) + 4;
            ip += 1;
            seq.store_seq(pre.slice(anchor, ip - anchor), REPCODE1_TO_OFFBASE, mlen);
            done = true;
        } else if match_long_index > dict_start_index
            && seg_of(match_long_index as usize).rd64(match_long_index as usize) == pre.rd64(ip)
        {
            let ml = match_long_index as usize;
            let seg = seg_of(ml);
            let match_end = if match_long_index < prefix_start_index {
                dict_end
            } else {
                iend
            };
            let low_match = if match_long_index < prefix_start_index {
                dict_start
            } else {
                psi
            };
            mlen = count_2segments(&pre, ip + 8, seg, ml + 8, iend, match_end, psi) + 8;
            let offset = curr - match_long_index;
            let mut m = ml;
            while ip > anchor && m > low_match && pre.at(ip - 1) == seg.at(m - 1) {
                ip -= 1;
                m -= 1;
                mlen += 1;
            }
            offset_2 = offset_1;
            offset_1 = offset;
            seq.store_seq(
                pre.slice(anchor, ip - anchor),
                offset_to_offbase(offset),
                mlen,
            );
            done = true;
        } else if match_index > dict_start_index
            && seg_of(match_index as usize).rd32(match_index as usize) == pre.rd32(ip)
        {
            let mi = match_index as usize;
            let h3 = hash_ptr(&pre, ip + 1, h_bits_l, 8);
            let match_index3 = hash_long[h3];
            hash_long[h3] = curr.wrapping_add(1);
            let offset: u32;
            if match_index3 > dict_start_index
                && seg_of(match_index3 as usize).rd64(match_index3 as usize) == pre.rd64(ip + 1)
            {
                let m3 = match_index3 as usize;
                let seg = seg_of(m3);
                let match_end = if match_index3 < prefix_start_index {
                    dict_end
                } else {
                    iend
                };
                let low_match = if match_index3 < prefix_start_index {
                    dict_start
                } else {
                    psi
                };
                mlen = count_2segments(&pre, ip + 9, seg, m3 + 8, iend, match_end, psi) + 8;
                ip += 1;
                offset = curr + 1 - match_index3;
                let mut m = m3;
                while ip > anchor && m > low_match && pre.at(ip - 1) == seg.at(m - 1) {
                    ip -= 1;
                    m -= 1;
                    mlen += 1;
                }
            } else {
                let seg = seg_of(mi);
                let match_end = if match_index < prefix_start_index {
                    dict_end
                } else {
                    iend
                };
                let low_match = if match_index < prefix_start_index {
                    dict_start
                } else {
                    psi
                };
                mlen = count_2segments(&pre, ip + 4, seg, mi + 4, iend, match_end, psi) + 4;
                offset = curr - match_index;
                let mut m = mi;
                while ip > anchor && m > low_match && pre.at(ip - 1) == seg.at(m - 1) {
                    ip -= 1;
                    m -= 1;
                    mlen += 1;
                }
            }
            offset_2 = offset_1;
            offset_1 = offset;
            seq.store_seq(
                pre.slice(anchor, ip - anchor),
                offset_to_offbase(offset),
                mlen,
            );
            done = true;
        }
        if !done {
            ip += ((ip - anchor) >> K_SEARCH_STRENGTH) + 1;
            continue;
        }
        mlength = mlen;
        ip += mlength;
        anchor = ip;
        if ip <= ilimit {
            let index_to_insert = curr.wrapping_add(2);
            hash_long[hash_ptr(&pre, index_to_insert as usize, h_bits_l, 8)] = index_to_insert;
            hash_long[hash_ptr(&pre, ip - 2, h_bits_l, 8)] = (ip - 2) as u32;
            hash_small[hash_ptr(&pre, index_to_insert as usize, h_bits_s, mls)] = index_to_insert;
            hash_small[hash_ptr(&pre, ip - 1, h_bits_s, mls)] = (ip - 1) as u32;
            while ip <= ilimit {
                let current2 = ip as u32;
                let rep_index2 = current2.wrapping_sub(offset_2);
                if (prefix_start_index.wrapping_sub(1).wrapping_sub(rep_index2) >= 3)
                    && (offset_2 <= current2.wrapping_sub(dict_start_index))
                    && seg_of(rep_index2 as usize).rd32(rep_index2 as usize) == pre.rd32(ip)
                {
                    let rep_end2 = if rep_index2 < prefix_start_index {
                        dict_end
                    } else {
                        iend
                    };
                    let rep_length2 = count_2segments(
                        &pre,
                        ip + 4,
                        seg_of(rep_index2 as usize),
                        rep_index2 as usize + 4,
                        iend,
                        rep_end2,
                        psi,
                    ) + 4;
                    std::mem::swap(&mut offset_1, &mut offset_2);
                    seq.store_seq(&[], REPCODE1_TO_OFFBASE, rep_length2);
                    hash_small[hash_ptr(&pre, ip, h_bits_s, mls)] = current2;
                    hash_long[hash_ptr(&pre, ip, h_bits_l, 8)] = current2;
                    ip += rep_length2;
                    anchor = ip;
                    continue;
                }
                break;
            }
        }
    }
    rep[0] = offset_1;
    rep[1] = offset_2;
    iend - anchor
}
