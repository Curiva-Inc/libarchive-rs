//! zstd encoder (port of libzstd 1.5.5 lib/compress/*).
#![allow(dead_code)]

pub mod fse;
pub mod hist;
pub mod huf;
pub mod literals;
pub mod util;

/// Encoder error codes (names follow `ZSTD_ErrorCode`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ZErr {
    Generic,
    DstSizeTooSmall,
    SrcSizeWrong,
    TableLogTooLarge,
    MaxSymbolValueTooLarge,
    MaxSymbolValueTooSmall,
    CorruptionDetected,
}

pub type Res<T> = Result<T, ZErr>;

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
#[repr(u32)]
pub enum Strategy {
    Fast = 1,
    DFast = 2,
    Greedy = 3,
    Lazy = 4,
    Lazy2 = 5,
    BtLazy2 = 6,
    BtOpt = 7,
    BtUltra = 8,
    BtUltra2 = 9,
}
