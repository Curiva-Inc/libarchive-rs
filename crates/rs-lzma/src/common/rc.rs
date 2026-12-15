//! Range coder constants (`rangecoder/range_common.h`).
pub const RC_SHIFT_BITS: u32 = 8;
pub const RC_TOP_BITS: u32 = 24;
pub const RC_TOP_VALUE: u32 = 1 << RC_TOP_BITS;
pub const RC_BIT_MODEL_TOTAL_BITS: u32 = 11;
pub const RC_BIT_MODEL_TOTAL: u32 = 1 << RC_BIT_MODEL_TOTAL_BITS;
pub const RC_MOVE_BITS: u32 = 5;
/// `probability` is a `u16`.
pub type Probability = u16;
/// Initial probability value (`bit_reset`).
pub const PROB_INIT: Probability = (RC_BIT_MODEL_TOTAL >> 1) as Probability;

/// `bittree_reset`.
pub fn bittree_reset(probs: &mut [Probability]) {
    for p in probs {
        *p = PROB_INIT;
    }
}
