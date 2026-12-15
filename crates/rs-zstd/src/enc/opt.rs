//! Optimal parser: btopt, btultra, btultra2. C: lib/compress/zstd_opt.c

use super::entropy::EntropyCTables;
use super::seqstore::*;
use super::window::*;
use super::Strategy;

/// C: ZSTD_compressBlock_{btopt,btultra,btultra2}[_extDict|_dictMatchState].
/// `prev_entropy` = `prevCBlock->entropy` (C: ms->opt.symbolCosts). Returns the last literals size.
#[allow(clippy::too_many_arguments)]
pub fn compress_block(
    _ms: &mut MatchState,
    _seq: &mut SeqStore,
    _rep: &mut [u32; 3],
    _prev_entropy: &EntropyCTables,
    _strategy: Strategy,
    _dict_mode: DictMode,
    _src: usize,
    _src_size: usize,
) -> usize {
    todo!("opt")
}
