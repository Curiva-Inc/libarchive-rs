//! Public types of liblzma's `lzma/base.h`, `check.h`, `lzma12.h`, `bcj.h`, `delta.h`, `filter.h`, `vli.h`.

/// `lzma_ret`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum Ret {
    Ok = 0,
    StreamEnd = 1,
    NoCheck = 2,
    UnsupportedCheck = 3,
    GetCheck = 4,
    MemError = 5,
    MemlimitError = 6,
    FormatError = 7,
    OptionsError = 8,
    DataError = 9,
    BufError = 10,
    ProgError = 11,
    SeekNeeded = 12,
}

impl Ret {
    pub fn from_i32(v: i32) -> Option<Ret> {
        Some(match v {
            0 => Ret::Ok,
            1 => Ret::StreamEnd,
            2 => Ret::NoCheck,
            3 => Ret::UnsupportedCheck,
            4 => Ret::GetCheck,
            5 => Ret::MemError,
            6 => Ret::MemlimitError,
            7 => Ret::FormatError,
            8 => Ret::OptionsError,
            9 => Ret::DataError,
            10 => Ret::BufError,
            11 => Ret::ProgError,
            12 => Ret::SeekNeeded,
            _ => return None,
        })
    }
}

/// `lzma_action`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Action {
    Run = 0,
    SyncFlush = 1,
    FullFlush = 2,
    Finish = 3,
    FullBarrier = 4,
}

impl Action {
    pub fn from_u32(v: u32) -> Option<Action> {
        Some(match v {
            0 => Action::Run,
            1 => Action::SyncFlush,
            2 => Action::FullFlush,
            3 => Action::Finish,
            4 => Action::FullBarrier,
            _ => return None,
        })
    }
}

/// `lzma_check`: a newtype because the stream header may carry any value 0..=15.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Check(pub u32);

impl Check {
    pub const NONE: Check = Check(0);
    pub const CRC32: Check = Check(1);
    pub const CRC64: Check = Check(4);
    pub const SHA256: Check = Check(10);
}
pub const CHECK_ID_MAX: u32 = 15;

/// `lzma_vli`.
pub type Vli = u64;
pub const VLI_MAX: u64 = u64::MAX / 2;
pub const VLI_UNKNOWN: u64 = u64::MAX;
pub const VLI_BYTES_MAX: usize = 9;

pub const LZMA_FILTER_X86: u64 = 0x04;
pub const LZMA_FILTER_POWERPC: u64 = 0x05;
pub const LZMA_FILTER_IA64: u64 = 0x06;
pub const LZMA_FILTER_ARM: u64 = 0x07;
pub const LZMA_FILTER_ARMTHUMB: u64 = 0x08;
pub const LZMA_FILTER_ARM64: u64 = 0x0A;
pub const LZMA_FILTER_SPARC: u64 = 0x09;
pub const LZMA_FILTER_DELTA: u64 = 0x03;
pub const LZMA_FILTER_LZMA1: u64 = 0x4000_0000_0000_0001;
pub const LZMA_FILTER_LZMA2: u64 = 0x21;

pub const FILTERS_MAX: usize = 4;

pub const LZMA_DICT_SIZE_MIN: u32 = 4096;
pub const LZMA_DICT_SIZE_DEFAULT: u32 = 1 << 23;
pub const LZMA_LCLP_MIN: u32 = 0;
pub const LZMA_LCLP_MAX: u32 = 4;
pub const LZMA_LC_DEFAULT: u32 = 3;
pub const LZMA_LP_DEFAULT: u32 = 0;
pub const LZMA_PB_MIN: u32 = 0;
pub const LZMA_PB_MAX: u32 = 4;
pub const LZMA_PB_DEFAULT: u32 = 2;

pub const LZMA_PRESET_DEFAULT: u32 = 6;
pub const LZMA_PRESET_LEVEL_MASK: u32 = 0x1F;
pub const LZMA_PRESET_EXTREME: u32 = 0x8000_0000;

pub const LZMA_STREAM_HEADER_SIZE: usize = 12;
pub const LZMA_BLOCK_HEADER_SIZE_MIN: u32 = 8;
pub const LZMA_BLOCK_HEADER_SIZE_MAX: u32 = 1024;
pub const LZMA_BACKWARD_SIZE_MIN: u64 = 4;
pub const LZMA_BACKWARD_SIZE_MAX: u64 = 1 << 34;

pub const LZMA_TELL_NO_CHECK: u32 = 0x01;
pub const LZMA_TELL_UNSUPPORTED_CHECK: u32 = 0x02;
pub const LZMA_TELL_ANY_CHECK: u32 = 0x04;
pub const LZMA_IGNORE_CHECK: u32 = 0x10;
pub const LZMA_CONCATENATED: u32 = 0x08;
pub const LZMA_FAIL_FAST: u32 = 0x20;

/// `lzma_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Mode {
    Fast = 1,
    Normal = 2,
}

/// `lzma_match_finder`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum MatchFinder {
    Hc3 = 0x03,
    Hc4 = 0x04,
    Bt2 = 0x12,
    Bt3 = 0x13,
    Bt4 = 0x14,
}

/// `lzma_options_lzma`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LzmaOptions {
    pub dict_size: u32,
    /// Preset dictionary (empty = none).
    pub preset_dict: Vec<u8>,
    pub lc: u32,
    pub lp: u32,
    pub pb: u32,
    pub mode: Mode,
    pub nice_len: u32,
    pub mf: MatchFinder,
    pub depth: u32,
}

impl Default for LzmaOptions {
    fn default() -> Self {
        let mut o = LzmaOptions {
            dict_size: 0,
            preset_dict: Vec::new(),
            lc: 0,
            lp: 0,
            pb: 0,
            mode: Mode::Normal,
            nice_len: 0,
            mf: MatchFinder::Bt4,
            depth: 0,
        };
        crate::common::presets::lzma_lzma_preset(&mut o, LZMA_PRESET_DEFAULT);
        o
    }
}

/// `lzma_options_bcj`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BcjOptions {
    pub start_offset: u32,
}

/// `lzma_options_delta`; `dist` 1..=256, `type` is always `LZMA_DELTA_TYPE_BYTE` (0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeltaOptions {
    pub delta_type: u32,
    pub dist: u32,
}

/// Per-filter options (`lzma_filter.options`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterOptions {
    None,
    Lzma(LzmaOptions),
    Bcj(BcjOptions),
    Delta(DeltaOptions),
}

/// `lzma_filter`. A chain is a `&[Filter]` (the C array minus the `LZMA_VLI_UNKNOWN` terminator).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    pub id: u64,
    pub options: FilterOptions,
}

/// `lzma_stream_flags`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamFlags {
    pub version: u32,
    pub backward_size: u64,
    pub check: Check,
}

/// `lzma_block` (decoder-visible subset used across encoder/decoder).
#[derive(Clone, Debug)]
pub struct Block {
    pub version: u32,
    pub header_size: u32,
    pub check: Check,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub filters: Vec<Filter>,
    pub raw_check: [u8; 64],
    pub ignore_check: bool,
}

/// Memory-usage cap value meaning "unlimited" for liblzma is `UINT64_MAX`.
pub const MEMLIMIT_UNLIMITED: u64 = u64::MAX;
