//! Double-fast strategy. C: lib/compress/zstd_double_fast.c

use super::params::*;
use super::seqstore::*;
use super::window::*;

pub fn compress_block(_ms: &mut MatchState, _seq: &mut SeqStore, _rep: &mut [u32; 3], _dm: DictMode, _src: usize, _src_size: usize) -> usize {
    todo!("dfast")
}
