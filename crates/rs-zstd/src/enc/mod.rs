//! zstd encoder (port of libzstd 1.5.5 lib/compress/*).
#![allow(dead_code)]
// A faithful, line-for-line port of C: keep its loop shapes, argument lists and
// assigned-then-overwritten state rather than restyle them (byte-exactness first).
#![allow(
    clippy::needless_range_loop,
    clippy::too_many_arguments,
    clippy::manual_div_ceil,
    clippy::manual_clamp,
    clippy::needless_late_init,
    clippy::unnecessary_cast,
    unused_assignments
)]

pub mod cdict;
pub mod ctx;
pub mod dfast;
pub mod dict;
pub mod entropy;
pub mod fast;
pub mod fse;
pub mod hist;
pub mod huf;
pub mod lazy;
pub mod ldm;
pub mod literals;
pub mod opt;
pub mod params;
pub mod seqstore;
pub mod sequences;
pub mod stream;
pub mod util;
pub mod window;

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
