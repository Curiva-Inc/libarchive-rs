//! zstd encoder (port of libzstd 1.5.5 lib/compress/*).
#![allow(dead_code)]

pub mod entropy;
pub mod fast;
pub mod fse;
pub mod hist;
pub mod huf;
pub mod literals;
pub mod params;
pub mod seqstore;
pub mod sequences;
pub mod util;
pub mod window;
pub mod cdict;
pub mod ctx;
pub mod stream;
pub mod dict;
pub mod dfast;
pub mod lazy;
pub mod ldm;
pub mod opt;

pub use crate::common::error::ErrorCode as ZErr;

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
