//! Shared constants and tables (C: zstd.h, zstd_internal.h, fse.h, huf.h, zstd_decompress_internal.h).

pub const ZSTD_MAGICNUMBER: u32 = 0xFD2F_B528;
pub const ZSTD_MAGIC_DICTIONARY: u32 = 0xEC30_A437;
pub const ZSTD_MAGIC_SKIPPABLE_START: u32 = 0x184D_2A50;
pub const ZSTD_MAGIC_SKIPPABLE_MASK: u32 = 0xFFFF_FFF0;

pub const ZSTD_BLOCKSIZELOG_MAX: u32 = 17;
pub const ZSTD_BLOCKSIZE_MAX: usize = 1 << ZSTD_BLOCKSIZELOG_MAX;

pub const ZSTD_CONTENTSIZE_UNKNOWN: u64 = u64::MAX;
pub const ZSTD_CONTENTSIZE_ERROR: u64 = u64::MAX - 1;

pub const ZSTD_FRAMEHEADERSIZE_MAX: usize = 18;
pub const ZSTD_FRAMEHEADERSIZE_PREFIX_ZSTD1: usize = 5;
pub const ZSTD_FRAMEHEADERSIZE_MIN_ZSTD1: usize = 6;
pub const ZSTD_SKIPPABLEHEADERSIZE: usize = 8;

pub const ZSTD_WINDOWLOG_MAX_32: u32 = 30;
pub const ZSTD_WINDOWLOG_MAX_64: u32 = 31;
/// LP64 target.
pub const ZSTD_WINDOWLOG_MAX: u32 = ZSTD_WINDOWLOG_MAX_64;
pub const ZSTD_WINDOWLOG_MIN: u32 = 10;
pub const ZSTD_WINDOWLOG_ABSOLUTEMIN: u32 = 10;
pub const ZSTD_WINDOWLOG_LIMIT_DEFAULT: u32 = 27;

pub const ZSTD_FCS_FIELD_SIZE: [usize; 4] = [0, 2, 4, 8];
pub const ZSTD_DID_FIELD_SIZE: [usize; 4] = [0, 1, 2, 4];

pub const ZSTD_FRAMEIDSIZE: usize = 4;
pub const ZSTD_BLOCKHEADERSIZE: usize = 3;
pub const ZSTD_FRAMECHECKSUMSIZE: usize = 4;

pub const MIN_SEQUENCES_SIZE: usize = 1;
pub const MIN_CBLOCK_SIZE: usize = 2;
pub const MIN_LITERALS_FOR_4_STREAMS: usize = 6;

pub const ZSTD_REP_NUM: usize = 3;
pub const REP_START_VALUE: [u32; ZSTD_REP_NUM] = [1, 4, 8];

pub const LONGNBSEQ: usize = 0x7F00;
pub const MINMATCH: usize = 3;

pub const LIT_BITS: u32 = 8;
pub const LIT_HUF_LOG: u32 = 11;
pub const MAX_LIT: usize = (1 << LIT_BITS) - 1;
pub const MAX_ML: usize = 52;
pub const MAX_LL: usize = 35;
pub const DEFAULT_MAX_OFF: usize = 28;
pub const MAX_OFF: usize = 31;
pub const MAX_SEQ: usize = MAX_ML; // max(MaxLL, MaxML)
pub const ML_FSE_LOG: u32 = 9;
pub const LL_FSE_LOG: u32 = 9;
pub const OFF_FSE_LOG: u32 = 8;
pub const MAX_FSE_LOG: u32 = 9;
pub const MAX_ML_BITS: u32 = 16;
pub const MAX_LL_BITS: u32 = 16;

pub const ZSTD_MAX_HUF_HEADER_SIZE: usize = 128;

pub const FSE_MAX_MEMORY_USAGE: u32 = 14;
pub const FSE_DEFAULT_MEMORY_USAGE: u32 = 13;
pub const FSE_MAX_SYMBOL_VALUE: usize = 255;
pub const FSE_MAX_TABLELOG: u32 = FSE_MAX_MEMORY_USAGE - 2;
pub const FSE_MAX_TABLESIZE: usize = 1 << FSE_MAX_TABLELOG;
pub const FSE_DEFAULT_TABLELOG: u32 = FSE_DEFAULT_MEMORY_USAGE - 2;
pub const FSE_MIN_TABLELOG: u32 = 5;
pub const FSE_TABLELOG_ABSOLUTE_MAX: u32 = 15;

/// C: `FSE_TABLESTEP`.
#[inline]
pub const fn fse_tablestep(table_size: usize) -> usize {
    (table_size >> 1) + (table_size >> 3) + 3
}

pub const HUF_BLOCKSIZE_MAX: usize = 128 * 1024;
pub const HUF_TABLELOG_MAX: u32 = 12;
pub const HUF_TABLELOG_DEFAULT: u32 = 11;
pub const HUF_SYMBOLVALUE_MAX: usize = 255;
pub const HUF_TABLELOG_ABSOLUTEMAX: u32 = 12;

/// C: `blockType_e`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockType {
    Raw = 0,
    Rle = 1,
    Compressed = 2,
    Reserved = 3,
}

/// C: `symbolEncodingType_e`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolEncodingType {
    Basic = 0,
    Rle = 1,
    Compressed = 2,
    Repeat = 3,
}

pub const LL_BITS: [u8; MAX_LL + 1] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
pub const LL_DEFAULT_NORM: [i16; MAX_LL + 1] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
pub const LL_DEFAULT_NORM_LOG: u32 = 6;

pub const ML_BITS: [u8; MAX_ML + 1] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
pub const ML_DEFAULT_NORM: [i16; MAX_ML + 1] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
pub const ML_DEFAULT_NORM_LOG: u32 = 6;

pub const OF_DEFAULT_NORM: [i16; DEFAULT_MAX_OFF + 1] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];
pub const OF_DEFAULT_NORM_LOG: u32 = 5;

// Decoder-side base tables (C: zstd_decompress_internal.h), shared for convenience.
pub const LL_BASE: [u32; MAX_LL + 1] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    0x80, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000,
];
pub const OF_BASE: [u32; MAX_OFF + 1] = [
    0, 1, 1, 5, 0xD, 0x1D, 0x3D, 0x7D, 0xFD, 0x1FD, 0x3FD, 0x7FD, 0xFFD, 0x1FFD, 0x3FFD, 0x7FFD,
    0xFFFD, 0x1FFFD, 0x3FFFD, 0x7FFFD, 0xFFFFD, 0x1FFFFD, 0x3FFFFD, 0x7FFFFD, 0xFFFFFD, 0x1FFFFFD,
    0x3FFFFFD, 0x7FFFFFD, 0xFFFFFFD, 0x1FFFFFFD, 0x3FFFFFFD, 0x7FFFFFFD,
];
pub const OF_BITS: [u8; MAX_OFF + 1] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
pub const ML_BASE: [u32; MAX_ML + 1] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 0x83, 0x103, 0x203,
    0x403, 0x803, 0x1003, 0x2003, 0x4003, 0x8003, 0x10003,
];
