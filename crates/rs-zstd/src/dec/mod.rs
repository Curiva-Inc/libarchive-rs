// Index loops mirror the C loops one to one; closure-with-`?` blocks mirror the C goto-free error flow.
#![allow(clippy::needless_range_loop, clippy::redundant_closure_call)]

//! Decoder (C: lib/decompress/*).
pub mod block;
pub mod ctx;
pub mod ddict;
pub mod frame;
pub mod huf;
pub mod stream;
