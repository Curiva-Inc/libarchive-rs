//! `lzma_next_coder`: the polymorphic coder interface every filter/container implements.
use super::types::*;

/// A coder in a chain. `code` mirrors the C `lzma_next_coder.code` callback: it consumes `input[*in_pos..]`
/// and fills `out[*out_pos..]`, advancing both positions, and returns an `lzma_ret`.
pub trait NextCoder {
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret;

    /// `get_check` (container decoders only).
    fn get_check(&self) -> Check {
        Check::NONE
    }

    /// `memconfig` (container decoders only): `Ret::ProgError` when unsupported, as in the C when the callback is NULL.
    fn memconfig(
        &mut self,
        _memusage: &mut u64,
        _old_memlimit: &mut u64,
        _new_memlimit: u64,
    ) -> Ret {
        Ret::ProgError
    }
}
