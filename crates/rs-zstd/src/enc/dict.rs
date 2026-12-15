//! Dictionary loading and digested dictionaries.
//! C: zstd_compress.c (ZSTD_loadDictionaryContent, ZSTD_loadCEntropy, ZSTD_compress_insertDictionary,
//! ZSTD_createCDict*, ZSTD_reset_matchState).

use super::cdict::CDict;
use super::ctx::{overflow_correct_ms, DictContentType};
use super::entropy::CBlockState;
use super::fse;
use super::huf::{self, HufRepeat};
use super::literals::HufRepeatMode;
use super::params::*;
use super::sequences::FseRepeat;
use super::util::*;
use super::window::*;
use super::{Res, Strategy, ZErr};
use crate::common::consts::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResetTarget {
    CDict,
    CCtx,
}

pub const ZSTD_HASHLOG3_MAX: u32 = 17;

/// C: ZSTD_bitmix
pub fn bitmix(mut val: u64, len: u64) -> u64 {
    val ^= val.rotate_right(49) ^ val.rotate_right(24);
    val = val.wrapping_mul(0x9FB2_1C65_1E98_DF25);
    val ^= (val >> 35).wrapping_add(len);
    val = val.wrapping_mul(0x9FB2_1C65_1E98_DF25);
    val ^ (val >> 28)
}

/// C: ZSTD_reset_matchState (tables are always cleaned, index always restarted).
pub fn reset_match_state(
    ms: &mut MatchState,
    c: &CParams,
    use_row: ParamSwitch,
    target: ResetTarget,
) {
    let chain_size = if allocate_chain_table(c.strategy, use_row, false) {
        1usize << c.chain_log
    } else {
        0
    };
    let h_size = 1usize << c.hash_log;
    let hash_log3 = if target == ResetTarget::CCtx && c.min_match == 3 {
        c.window_log.min(ZSTD_HASHLOG3_MAX)
    } else {
        0
    };
    let h3_size = if hash_log3 != 0 {
        1usize << hash_log3
    } else {
        0
    };
    ms.window = Window::new();
    ms.hash_log3 = hash_log3;
    ms.lazy_skipping = false;
    // ZSTD_invalidateMatchState
    ms.window.clear();
    ms.next_to_update = ms.window.dict_limit;
    ms.loaded_dict_end = 0;
    ms.opt.lit_length_sum = 0;
    ms.dict_match_state = None;
    ms.hash_table = vec![0u32; h_size];
    ms.chain_table = vec![0u32; chain_size];
    ms.hash_table3 = vec![0u32; h3_size];
    if row_match_finder_used(c.strategy, use_row) {
        ms.tag_table = vec![0u8; h_size];
        if target == ResetTarget::CCtx {
            ms.hash_salt = bitmix(ms.hash_salt, 8) ^ bitmix(ms.hash_salt_entropy as u64, 4);
        } else {
            ms.hash_salt = 0;
        }
        let row_log = c.search_log.clamp(4, 6);
        ms.row_hash_log = c.hash_log - row_log;
    }
    if target == ResetTarget::CCtx && c.strategy >= Strategy::BtOpt {
        ms.opt.lit_freq = vec![0; 1 << LIT_BITS];
        ms.opt.lit_length_freq = vec![0; MAX_LL + 1];
        ms.opt.match_length_freq = vec![0; MAX_ML + 1];
        ms.opt.off_code_freq = vec![0; MAX_OFF + 1];
    }
    ms.c_params = Some(*c);
    ms.dedicated_dict_search = false;
}

/// C: ZSTD_loadDictionaryContent
pub fn load_dictionary_content(
    ms: &mut MatchState,
    ldm: Option<&mut super::ldm::LdmState>,
    params: &AppliedParams,
    src: &[u8],
    dtlm: Dtlm,
    tfp: TableFillPurpose,
) -> Res<()> {
    let mut src = src;
    {
        let mut max_dict_size: u32 = ZSTD_CURRENT_MAX - WINDOW_START_INDEX;
        if cdict_indices_are_tagged(&params.c_params) && tfp == TableFillPurpose::ForCDict {
            let short_cache_max = (1u32 << (32 - SHORT_CACHE_TAG_BITS)) - WINDOW_START_INDEX;
            max_dict_size = max_dict_size.min(short_cache_max);
        }
        if src.len() as u64 > max_dict_size as u64 {
            src = &src[src.len() - max_dict_size as usize..];
        }
    }
    ms.window.update(src, false);
    let iend_idx = ms.window.end_index();
    if let Some(ls) = ldm {
        if params.ldm_params.enable_ldm == ParamSwitch::Enable {
            ls.load_dictionary(src, params.force_window, &params.ldm_params);
        }
    }
    if params.c_params.strategy < Strategy::BtUltra {
        let max_dict_size: usize = 8usize
            << params
                .c_params
                .hash_log
                .max(params.c_params.chain_log)
                .min(28);
        if src.len() > max_dict_size {
            src = &src[src.len() - max_dict_size..];
        }
    }
    let ip_idx = iend_idx.wrapping_sub(src.len() as u32);
    ms.next_to_update = ip_idx;
    ms.loaded_dict_end = if params.force_window { 0 } else { iend_idx };
    ms.force_non_contiguous = params.deterministic_ref_prefix;
    if src.len() <= HASH_READ_SIZE {
        return Ok(());
    }
    overflow_correct_ms(ms, params, ip_idx, iend_idx);
    let iend = iend_idx as usize;
    match params.c_params.strategy {
        Strategy::Fast => super::fast::fill_hash_table(ms, iend, dtlm, tfp),
        Strategy::DFast => super::dfast::fill_double_hash_table(ms, iend, dtlm, tfp),
        Strategy::Greedy | Strategy::Lazy | Strategy::Lazy2 => {
            if params.use_row_match_finder == ParamSwitch::Enable {
                for t in ms.tag_table.iter_mut() {
                    *t = 0;
                }
                super::lazy::row_update(ms, iend - HASH_READ_SIZE);
            } else {
                super::lazy::insert_and_find_first_index(ms, iend - HASH_READ_SIZE);
            }
        }
        Strategy::BtLazy2 | Strategy::BtOpt | Strategy::BtUltra | Strategy::BtUltra2 => {
            super::lazy::update_tree(ms, iend - HASH_READ_SIZE, iend);
        }
    }
    ms.next_to_update = iend_idx;
    Ok(())
}

/// C: ZSTD_dictNCountRepeat
fn dict_ncount_repeat(
    norm: &[i16],
    dict_max_symbol_value: u32,
    max_symbol_value: u32,
) -> FseRepeat {
    if dict_max_symbol_value < max_symbol_value {
        return FseRepeat::Check;
    }
    for s in 0..=max_symbol_value as usize {
        if norm[s] == 0 {
            return FseRepeat::Check;
        }
    }
    FseRepeat::Valid
}

/// C: ZSTD_loadCEntropy. Returns the number of dictionary bytes consumed (header + entropy tables).
pub fn load_c_entropy(bs: &mut CBlockState, dict: &[u8]) -> Res<usize> {
    let mut pos = 8usize;
    bs.entropy.huf.repeat_mode = HufRepeatMode(HufRepeat::Check);
    {
        let mut max_symbol_value = 255u32;
        let (huf_header_size, has_zero_weights) = huf::read_ctable(
            &mut bs.entropy.huf.ctable,
            &mut max_symbol_value,
            &dict[pos.min(dict.len())..],
        )
        .map_err(|_| ZErr::DictionaryCorrupted)?;
        if !has_zero_weights {
            bs.entropy.huf.repeat_mode = HufRepeatMode(HufRepeat::Valid);
        }
        if max_symbol_value < 255 {
            return Err(ZErr::DictionaryCorrupted);
        }
        pos += huf_header_size;
    }
    let mut offcode_ncount = [0i16; MAX_OFF + 1];
    let mut offcode_max_value = MAX_OFF as u32;
    {
        let mut offcode_log = 0u32;
        let n = fse::read_ncount(
            &mut offcode_ncount,
            &mut offcode_max_value,
            &mut offcode_log,
            &dict[pos.min(dict.len())..],
        )
        .map_err(|_| ZErr::DictionaryCorrupted)?;
        if offcode_log > OFF_FSE_LOG {
            return Err(ZErr::DictionaryCorrupted);
        }
        fse::build_ctable(
            &mut bs.entropy.fse.offcode,
            &offcode_ncount,
            MAX_OFF as u32,
            offcode_log,
        )
        .map_err(|_| ZErr::DictionaryCorrupted)?;
        pos += n;
    }
    {
        let mut norm = [0i16; MAX_ML + 1];
        let mut max_value = MAX_ML as u32;
        let mut log = 0u32;
        let n = fse::read_ncount(
            &mut norm,
            &mut max_value,
            &mut log,
            &dict[pos.min(dict.len())..],
        )
        .map_err(|_| ZErr::DictionaryCorrupted)?;
        if log > ML_FSE_LOG {
            return Err(ZErr::DictionaryCorrupted);
        }
        fse::build_ctable(&mut bs.entropy.fse.matchlength, &norm, max_value, log)
            .map_err(|_| ZErr::DictionaryCorrupted)?;
        bs.entropy.fse.matchlength_repeat = dict_ncount_repeat(&norm, max_value, MAX_ML as u32);
        pos += n;
    }
    {
        let mut norm = [0i16; MAX_LL + 1];
        let mut max_value = MAX_LL as u32;
        let mut log = 0u32;
        let n = fse::read_ncount(
            &mut norm,
            &mut max_value,
            &mut log,
            &dict[pos.min(dict.len())..],
        )
        .map_err(|_| ZErr::DictionaryCorrupted)?;
        if log > LL_FSE_LOG {
            return Err(ZErr::DictionaryCorrupted);
        }
        fse::build_ctable(&mut bs.entropy.fse.litlength, &norm, max_value, log)
            .map_err(|_| ZErr::DictionaryCorrupted)?;
        bs.entropy.fse.litlength_repeat = dict_ncount_repeat(&norm, max_value, MAX_LL as u32);
        pos += n;
    }
    if pos + 12 > dict.len() {
        return Err(ZErr::DictionaryCorrupted);
    }
    bs.rep[0] = rd32(dict, pos);
    bs.rep[1] = rd32(dict, pos + 4);
    bs.rep[2] = rd32(dict, pos + 8);
    pos += 12;
    {
        let dict_content_size = dict.len() - pos;
        let mut offcode_max = MAX_OFF as u32;
        if dict_content_size as u64 <= (u32::MAX as u64) - (128 << 10) {
            let max_offset = dict_content_size as u32 + (128 << 10);
            offcode_max = highbit32(max_offset);
        }
        bs.entropy.fse.offcode_repeat = dict_ncount_repeat(
            &offcode_ncount,
            offcode_max_value,
            offcode_max.min(MAX_OFF as u32),
        );
        for u in 0..3 {
            if bs.rep[u] == 0 || bs.rep[u] as usize > dict_content_size {
                return Err(ZErr::DictionaryCorrupted);
            }
        }
    }
    Ok(pos)
}

/// C: ZSTD_loadZstdDictionary. Returns the dictID.
fn load_zstd_dictionary(
    bs: &mut CBlockState,
    ms: &mut MatchState,
    ldm: Option<&mut super::ldm::LdmState>,
    params: &AppliedParams,
    dict: &[u8],
    dtlm: Dtlm,
    tfp: TableFillPurpose,
) -> Res<u32> {
    let dict_id = if params.f_params.no_dict_id_flag {
        0
    } else {
        rd32(dict, 4)
    };
    let e_size = load_c_entropy(bs, dict)?;
    load_dictionary_content(ms, ldm, params, &dict[e_size..], dtlm, tfp)?;
    Ok(dict_id)
}

/// C: ZSTD_compress_insertDictionary. Returns the dictID.
pub fn compress_insert_dictionary(
    bs: &mut CBlockState,
    ms: &mut MatchState,
    ldm: Option<&mut super::ldm::LdmState>,
    params: &AppliedParams,
    dict: &[u8],
    content_type: DictContentType,
    dtlm: Dtlm,
    tfp: TableFillPurpose,
) -> Res<u32> {
    if dict.len() < 8 {
        if content_type == DictContentType::FullDict {
            return Err(ZErr::DictionaryWrong);
        }
        return Ok(0);
    }
    bs.reset();
    if content_type == DictContentType::RawContent {
        load_dictionary_content(ms, ldm, params, dict, dtlm, tfp)?;
        return Ok(0);
    }
    if rd32(dict, 0) != ZSTD_MAGIC_DICTIONARY {
        if content_type == DictContentType::Auto {
            load_dictionary_content(ms, ldm, params, dict, dtlm, tfp)?;
            return Ok(0);
        }
        return Err(ZErr::DictionaryWrong);
    }
    load_zstd_dictionary(bs, ms, ldm, params, dict, dtlm, tfp)
}

impl CDict {
    /// C: ZSTD_createCDict (dictionary copied, content type auto).
    pub fn new(dict: &[u8], level: i32) -> Res<CDict> {
        let c = get_cparams_internal(
            level,
            ZSTD_CONTENTSIZE_UNKNOWN,
            dict.len(),
            CParamMode::CreateCDict,
        );
        let mut p = CCtxParams::new(0);
        p.c_params = cparams_to_raw(&c);
        let mut cd = CDict::new_advanced2(dict, DictContentType::Auto, &p)?;
        cd.compression_level = if level == 0 {
            ZSTD_CLEVEL_DEFAULT
        } else {
            level
        };
        Ok(cd)
    }

    /// C: ZSTD_createCDict_advanced2 (without dedicated dict search).
    pub fn new_advanced2(
        dict: &[u8],
        content_type: DictContentType,
        original: &CCtxParams,
    ) -> Res<CDict> {
        let mut p = original.clone();
        if p.enable_dedicated_dict_search {
            return Err(ZErr::ParameterUnsupported); // DEVIATION: dedicated dict search is not ported
        }
        let c = get_cparams_from_cctx_params(
            &p,
            ZSTD_CONTENTSIZE_UNKNOWN,
            dict.len(),
            CParamMode::CreateCDict,
        );
        p.c_params = cparams_to_raw(&c);
        let use_row = resolve_row_match_finder_mode(p.use_row_match_finder, &c);
        let mut params = super::ctx::resolve_params(&p, c, ZSTD_CLEVEL_DEFAULT);
        params.use_row_match_finder = use_row;
        params.f_params.content_size_flag = true;
        let mut cd = CDict {
            ms: MatchState::default(),
            dict_content: dict.to_vec(),
            dict_content_size: dict.len(),
            dict_content_type: content_type,
            c_block_state: CBlockState::new(),
            dict_id: 0,
            compression_level: 0, // ZSTD_NO_CLEVEL
            use_row_match_finder: use_row,
        };
        cd.c_block_state.reset();
        reset_match_state(&mut cd.ms, &c, use_row, ResetTarget::CDict);
        let content = std::mem::take(&mut cd.dict_content);
        let r = compress_insert_dictionary(
            &mut cd.c_block_state,
            &mut cd.ms,
            None,
            &params,
            &content,
            content_type,
            Dtlm::Full,
            TableFillPurpose::ForCDict,
        );
        cd.dict_content = content;
        cd.dict_id = r?;
        Ok(cd)
    }

    /// C: ZSTD_getDictID_fromCDict
    pub fn dict_id(&self) -> u32 {
        self.dict_id
    }
}

pub fn cparams_to_raw(c: &CParams) -> CParamsRaw {
    CParamsRaw {
        window_log: c.window_log,
        chain_log: c.chain_log,
        hash_log: c.hash_log,
        search_log: c.search_log,
        min_match: c.min_match,
        target_length: c.target_length,
        strategy: c.strategy as u32,
    }
}
