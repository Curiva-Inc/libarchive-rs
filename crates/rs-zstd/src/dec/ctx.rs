//! Decompression context and shared decoder types (C: zstd_decompress_internal.h).

use std::sync::Arc;

use super::ddict::DDict;
use super::huf::HufDTable;
use crate::common::buffer::OutBuffer;
use crate::common::consts::*;
use crate::common::frame::{Format, FrameHeader};
use crate::common::fse::read_ncount;
use crate::common::mem::highbit32;
use crate::common::xxhash64::Xxh64;

/// C: `ZSTD_seqSymbol`.
#[derive(Clone, Copy, Default, Debug)]
pub struct SeqSymbol {
    pub next_state: u16,
    pub nb_additional_bits: u8,
    pub nb_bits: u8,
    pub base_value: u32,
}

/// C: `ZSTD_seqSymbol` table including its header (`tableLog`, `fastMode`).
#[derive(Clone, Debug)]
pub struct SeqTable {
    pub table_log: u32,
    pub fast_mode: u32,
    pub cells: Vec<SeqSymbol>,
}

impl SeqTable {
    pub fn new() -> Self {
        SeqTable {
            table_log: 0,
            fast_mode: 0,
            cells: vec![SeqSymbol::default(); 1 << 9],
        }
    }

    /// C: `ZSTD_buildSeqTable_rle`.
    pub fn build_rle(&mut self, base_value: u32, nb_add_bits: u8) {
        self.table_log = 0;
        self.fast_mode = 0;
        self.cells[0] = SeqSymbol {
            next_state: 0,
            nb_additional_bits: nb_add_bits,
            nb_bits: 0,
            base_value,
        };
    }

    /// C: `ZSTD_buildFSETable`.
    pub fn build_fse(
        &mut self,
        normalized_counter: &[i16],
        max_symbol_value: u32,
        base_value: &[u32],
        nb_additional_bits: &[u8],
        table_log: u32,
    ) {
        let max_sv1 = max_symbol_value as usize + 1;
        let table_size = 1usize << table_log;
        let mut symbol_next = [0u16; MAX_SEQ + 1];
        let mut sym = [0u8; 1 << 9];
        let mut high_threshold = table_size - 1;

        self.table_log = table_log;
        self.fast_mode = 1;
        let large_limit = (1i32 << (table_log - 1)) as i16;
        for s in 0..max_sv1 {
            let n = normalized_counter[s];
            if n == -1 {
                sym[high_threshold] = s as u8;
                high_threshold = high_threshold.wrapping_sub(1);
                symbol_next[s] = 1;
            } else {
                if n >= large_limit {
                    self.fast_mode = 0;
                }
                symbol_next[s] = n as u16;
            }
        }
        let table_mask = table_size - 1;
        let step = fse_tablestep(table_size);
        let mut position = 0usize;
        for s in 0..max_sv1 {
            let n = normalized_counter[s];
            for _ in 0..n.max(0) {
                sym[position] = s as u8;
                position = (position + step) & table_mask;
                while position > high_threshold {
                    position = (position + step) & table_mask;
                }
            }
        }
        for u in 0..table_size {
            let symbol = sym[u] as usize;
            let next_state = u32::from(symbol_next[symbol]);
            symbol_next[symbol] = symbol_next[symbol].wrapping_add(1);
            let nb_bits = table_log - highbit32(next_state);
            self.cells[u] = SeqSymbol {
                nb_bits: nb_bits as u8,
                next_state: ((next_state << nb_bits).wrapping_sub(table_size as u32)) as u16,
                nb_additional_bits: nb_additional_bits[symbol],
                base_value: base_value[symbol],
            };
        }
    }

    fn from_default(norm: &[i16], max_sv: u32, log: u32, base: &[u32], bits: &[u8]) -> Self {
        let mut t = SeqTable::new();
        t.build_fse(norm, max_sv, base, bits, log);
        t
    }
}

impl Default for SeqTable {
    fn default() -> Self {
        Self::new()
    }
}

/// C: `ZSTD_entropyDTables_t`.
#[derive(Clone, Debug)]
pub struct Entropy {
    pub ll: SeqTable,
    pub of: SeqTable,
    pub ml: SeqTable,
    pub huf: HufDTable,
    pub rep: [u32; ZSTD_REP_NUM],
}

impl Entropy {
    pub fn new() -> Self {
        Entropy {
            ll: SeqTable::new(),
            of: SeqTable::new(),
            ml: SeqTable::new(),
            huf: HufDTable::default(),
            rep: REP_START_VALUE,
        }
    }
}

impl Default for Entropy {
    fn default() -> Self {
        Self::new()
    }
}

/// C: `ZSTD_loadDEntropy`. Fills `entropy` from a zstd-format dictionary and returns the size of
/// the header (magic + id + entropy tables + repcodes).
pub fn load_d_entropy(entropy: &mut Entropy, dict: &[u8]) -> Result<usize, ErrorCode> {
    use super::huf::read_dtable_x2;
    use crate::common::mem::read_le32;
    let dict_size = dict.len();
    if dict_size <= 8 {
        return Err(ErrorCode::DictionaryCorrupted);
    }
    let mut p = 8usize;
    let h =
        read_dtable_x2(&mut entropy.huf, &dict[p..]).map_err(|_| ErrorCode::DictionaryCorrupted)?;
    p += h;

    // offsets
    {
        let mut norm = [0i16; MAX_OFF + 1];
        let mut max_value = MAX_OFF as u32;
        let mut log = 0u32;
        let hs = read_ncount(&mut norm, &mut max_value, &mut log, &dict[p..])
            .map_err(|_| ErrorCode::DictionaryCorrupted)?;
        if max_value as usize > MAX_OFF || log > OFF_FSE_LOG {
            return Err(ErrorCode::DictionaryCorrupted);
        }
        entropy
            .of
            .build_fse(&norm, max_value, &OF_BASE, &OF_BITS, log);
        p += hs;
    }
    // match lengths
    {
        let mut norm = [0i16; MAX_ML + 1];
        let mut max_value = MAX_ML as u32;
        let mut log = 0u32;
        let hs = read_ncount(&mut norm, &mut max_value, &mut log, &dict[p..])
            .map_err(|_| ErrorCode::DictionaryCorrupted)?;
        if max_value as usize > MAX_ML || log > ML_FSE_LOG {
            return Err(ErrorCode::DictionaryCorrupted);
        }
        entropy
            .ml
            .build_fse(&norm, max_value, &ML_BASE, &ML_BITS, log);
        p += hs;
    }
    // literal lengths
    {
        let mut norm = [0i16; MAX_LL + 1];
        let mut max_value = MAX_LL as u32;
        let mut log = 0u32;
        let hs = read_ncount(&mut norm, &mut max_value, &mut log, &dict[p..])
            .map_err(|_| ErrorCode::DictionaryCorrupted)?;
        if max_value as usize > MAX_LL || log > LL_FSE_LOG {
            return Err(ErrorCode::DictionaryCorrupted);
        }
        entropy
            .ll
            .build_fse(&norm, max_value, &LL_BASE, &LL_BITS, log);
        p += hs;
    }

    if p + 12 > dict_size {
        return Err(ErrorCode::DictionaryCorrupted);
    }
    let dict_content_size = dict_size - (p + 12);
    for i in 0..3 {
        let rep = read_le32(dict, p);
        p += 4;
        if rep == 0 || rep as usize > dict_content_size {
            return Err(ErrorCode::DictionaryCorrupted);
        }
        entropy.rep[i] = rep;
    }
    Ok(p)
}

use crate::common::error::ErrorCode;

/// Which table a `LLTptr`-style pointer refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TblSel {
    Default,
    Entropy,
    DDict,
}

/// C: `ZSTD_dStage`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DStage {
    GetFrameHeaderSize,
    DecodeFrameHeader,
    DecodeBlockHeader,
    DecompressBlock,
    DecompressLastBlock,
    CheckChecksum,
    DecodeSkippableHeader,
    SkipFrame,
}

/// C: `ZSTD_dStreamStage`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DStreamStage {
    Init,
    LoadHeader,
    Read,
    Load,
    Flush,
}

/// C: `ZSTD_dictUses_e`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DictUses {
    Indefinitely,
    DontUse,
    Once,
}

/// C: `ZSTD_litLocation_e`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LitLocation {
    NotInDst,
    InDst,
    Split,
}

/// C: `dctx->previousDstEnd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrevEnd {
    /// NULL.
    Null,
    /// End of the referenced dictionary content (before the first non-empty output).
    DictEnd,
    /// Arena index.
    Arena(usize),
}

/// Where the "previous segment" (extDict) bytes live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtSrc {
    None,
    /// The dictionary content held by the context (`dict_content`).
    Dict,
    /// A region of the output arena starting at the given index.
    Arena(usize),
}

pub const LIT_EXTRA_SIZE: usize = 1 << 16;
pub const WILDCOPY_OVERLENGTH: usize = 32;

/// C: `ZSTD_DCtx`.
pub struct DCtx {
    // entropy / tables
    pub(crate) entropy: Entropy,
    pub(crate) default_ll: SeqTable,
    pub(crate) default_of: SeqTable,
    pub(crate) default_ml: SeqTable,
    pub(crate) ll_sel: TblSel,
    pub(crate) ml_sel: TblSel,
    pub(crate) of_sel: TblSel,
    pub(crate) huf_in_ddict: bool,
    /// DDict whose tables `*_sel == DDict` / `huf_in_ddict` refer to.
    pub(crate) tables_ddict: Option<Arc<DDict>>,

    // history segments (C: prefixStart / virtualStart / dictEnd / previousDstEnd)
    pub(crate) prefix_start: usize,
    pub(crate) prev_end: PrevEnd,
    pub(crate) ext_src: ExtSrc,
    pub(crate) ext_len: usize,
    /// Dictionary bytes for `ExtSrc::Dict` (content only).
    pub(crate) dict_content: Arc<Vec<u8>>,
    pub(crate) dict_content_start: usize,
    /// Identity token of `dctx->dictEnd` (0 = NULL), used to derive `ddictIsCold`.
    pub(crate) dict_end_tok: u64,

    // frame state
    pub(crate) expected: usize,
    pub(crate) f_params: FrameHeader,
    pub(crate) processed_csize: u64,
    pub(crate) decoded_size: u64,
    pub(crate) b_type: BlockType,
    pub(crate) stage: DStage,
    pub(crate) lit_entropy: bool,
    pub(crate) fse_entropy: bool,
    pub(crate) xxh: Xxh64,
    pub(crate) header_size: usize,
    pub(crate) format: Format,
    pub(crate) force_ignore_checksum: bool,
    pub(crate) validate_checksum: bool,

    // literals of the current block
    pub(crate) lit: Vec<u8>,
    pub(crate) lit_size: usize,
    pub(crate) lit_location: LitLocation,
    /// For `Split`: virtual position (relative to the block's dst start) of `lit[0]`.
    pub(crate) lit_split_base: usize,
    pub(crate) rle_size: usize,

    // dictionary / ddict
    pub(crate) dict_id: u32,
    pub(crate) ddict_is_cold: bool,
    pub(crate) dict_uses: DictUses,
    pub(crate) ddict: Option<Arc<DDict>>,

    // streaming
    pub(crate) stream_stage: DStreamStage,
    pub(crate) in_buff: Vec<u8>,
    pub(crate) in_buff_size: usize,
    pub(crate) in_pos: usize,
    pub(crate) max_window_size: usize,
    pub(crate) out_buff: Vec<u8>,
    pub(crate) out_buff_size: usize,
    pub(crate) out_start: usize,
    pub(crate) out_end: usize,
    pub(crate) lh_size: usize,
    pub(crate) hostage_byte: bool,
    pub(crate) no_forward_progress: u32,
    pub(crate) out_buffer_mode_stable: bool,
    pub(crate) expected_out_buffer: (usize, usize, usize),
    pub(crate) header_buffer: [u8; ZSTD_FRAMEHEADERSIZE_MAX],
    pub(crate) oversized_duration: usize,
    pub(crate) disable_huf_asm: bool,
    pub(crate) ref_multiple_ddicts: bool,
}

pub const ZSTD_MAXWINDOWSIZE_DEFAULT: usize = (1usize << ZSTD_WINDOWLOG_LIMIT_DEFAULT) + 1;

impl DCtx {
    /// C: `ZSTD_createDCtx`.
    pub fn new() -> Self {
        let default_ll = SeqTable::from_default(
            &LL_DEFAULT_NORM,
            MAX_LL as u32,
            LL_DEFAULT_NORM_LOG,
            &LL_BASE,
            &LL_BITS,
        );
        let default_of = SeqTable::from_default(
            &OF_DEFAULT_NORM,
            DEFAULT_MAX_OFF as u32,
            OF_DEFAULT_NORM_LOG,
            &OF_BASE,
            &OF_BITS,
        );
        let default_ml = SeqTable::from_default(
            &ML_DEFAULT_NORM,
            MAX_ML as u32,
            ML_DEFAULT_NORM_LOG,
            &ML_BASE,
            &ML_BITS,
        );
        DCtx {
            entropy: Entropy::new(),
            default_ll,
            default_of,
            default_ml,
            ll_sel: TblSel::Entropy,
            ml_sel: TblSel::Entropy,
            of_sel: TblSel::Entropy,
            huf_in_ddict: false,
            tables_ddict: None,
            prefix_start: 0,
            prev_end: PrevEnd::Null,
            ext_src: ExtSrc::None,
            ext_len: 0,
            dict_content: Arc::new(Vec::new()),
            dict_content_start: 0,
            dict_end_tok: 0,
            expected: ZSTD_FRAMEHEADERSIZE_PREFIX_ZSTD1,
            f_params: FrameHeader::default(),
            processed_csize: 0,
            decoded_size: 0,
            b_type: BlockType::Reserved,
            stage: DStage::GetFrameHeaderSize,
            lit_entropy: false,
            fse_entropy: false,
            xxh: Xxh64::new(0),
            header_size: 0,
            format: Format::Zstd1,
            force_ignore_checksum: false,
            validate_checksum: false,
            lit: Vec::new(),
            lit_size: 0,
            lit_location: LitLocation::NotInDst,
            lit_split_base: 0,
            rle_size: 0,
            dict_id: 0,
            ddict_is_cold: false,
            dict_uses: DictUses::DontUse,
            ddict: None,
            stream_stage: DStreamStage::Init,
            in_buff: Vec::new(),
            in_buff_size: 0,
            in_pos: 0,
            max_window_size: ZSTD_MAXWINDOWSIZE_DEFAULT,
            out_buff: Vec::new(),
            out_buff_size: 0,
            out_start: 0,
            out_end: 0,
            lh_size: 0,
            hostage_byte: false,
            no_forward_progress: 0,
            out_buffer_mode_stable: false,
            expected_out_buffer: (0, 0, 0),
            header_buffer: [0; ZSTD_FRAMEHEADERSIZE_MAX],
            oversized_duration: 0,
            disable_huf_asm: false,
            ref_multiple_ddicts: false,
        }
    }
}

impl Default for DCtx {
    fn default() -> Self {
        Self::new()
    }
}

/// Convenience used by the stream code: the `ZSTD_outBuffer` identity for stable-buffer checks.
pub(crate) fn out_identity(o: &OutBuffer<'_>) -> (usize, usize, usize) {
    (o.dst.as_ptr() as usize, o.pos, o.dst.len())
}
