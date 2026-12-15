//! `sizeof()` constants of liblzma 5.4.5 structures on LP64 Linux that enter the
//! `lzma_*_encoder_memusage` results (calibrated against the oracle in `tests/enc_memusage.rs`).
pub const LZMA1_ENCODER_SIZE: u64 = 249552;
pub const LZMA2_CODER_SIZE: u64 = 65664;
