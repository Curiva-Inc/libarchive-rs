//! Digested dictionaries (C: ZSTD_CDict).
use super::entropy::CBlockState;
use super::params::*;
use super::window::MatchState;

pub struct CDict {
    pub ms: MatchState,
    pub dict_content: Vec<u8>,
    pub dict_content_size: usize,
    pub c_block_state: CBlockState,
    pub dict_id: u32,
    pub compression_level: i32,
    pub use_row_match_finder: ParamSwitch,
}
