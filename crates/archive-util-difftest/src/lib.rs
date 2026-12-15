//! Differential tests of the `archive` crate's leaf utilities (pathmatch,
//! getdate, cmdline, ppmd7/8, rb, time, ...) against the original C compiled
//! in `build.rs`.  The modules are re-exported so the tests name them
//! uniformly.
pub use archive::{
    cmdline, crc32, endian, getdate, pathmatch, ppmd7, ppmd8, ppmd_util, random, rb, time,
    xattr_names,
};
