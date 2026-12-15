//! Hash-chain, binary-tree (btlazy2 / DUBT) and row-based match finders and the
//! greedy / lazy / lazy2 / btlazy2 block compressors. C: lib/compress/zstd_lazy.c

use super::params::*;
use super::seqstore::*;
use super::window::*;
use super::Strategy;

/// C: ZSTD_insertAndFindFirstIndex. `ip` is an index.
pub fn insert_and_find_first_index(_ms: &mut MatchState, _ip: usize) -> u32 {
    todo!("lazy")
}

/// C: ZSTD_updateTree (mls = cParams.minMatch). `ip`/`iend` are indexes.
pub fn update_tree(_ms: &mut MatchState, _ip: usize, _iend: usize) {
    todo!("lazy")
}

/// C: ZSTD_updateTree_internal
pub fn update_tree_internal(_ms: &mut MatchState, _ip: usize, _iend: usize, _mls: u32, _dict_mode: DictMode) {
    todo!("lazy")
}

/// C: ZSTD_row_update
pub fn row_update(_ms: &mut MatchState, _ip: usize) {
    todo!("lazy")
}

/// C: ZSTD_compressBlock_{greedy,lazy,lazy2,btlazy2}[_row][_extDict|_dictMatchState].
/// `use_row` = row match finder in use (only for greedy/lazy/lazy2). Returns the last literals size.
#[allow(clippy::too_many_arguments)]
pub fn compress_block(
    _ms: &mut MatchState,
    _seq: &mut SeqStore,
    _rep: &mut [u32; 3],
    _strategy: Strategy,
    _use_row: bool,
    _dict_mode: DictMode,
    _src: usize,
    _src_size: usize,
) -> usize {
    todo!("lazy")
}
