//! Public encoder entry points on the stream object (`lzma_stream_encoder`, `lzma_easy_encoder`,
//! `lzma_alone_encoder`, `lzma_raw_encoder`).
use super::filter::lzma_raw_encoder_init;
use super::stream::{lzma_easy_preset, AloneEncoder, StreamEncoder};
use crate::common::stream::Stream;
use crate::common::types::*;

pub use super::block::{
    lzma_block_buffer_bound, lzma_block_buffer_bound64, lzma_block_buffer_encode,
    lzma_block_header_encode, lzma_block_header_size, lzma_block_uncomp_encode,
    lzma_filter_flags_encode, lzma_filter_flags_size,
};
pub use super::filter::{
    lzma_filter_encoder_is_supported, lzma_mt_block_size, lzma_properties_encode,
    lzma_properties_size, lzma_raw_encoder_memusage,
};
pub use super::stream::{
    lzma_easy_buffer_encode, lzma_easy_encoder_memusage, lzma_easy_preset as easy_preset_filters,
    lzma_raw_buffer_encode, lzma_stream_buffer_bound, lzma_stream_buffer_encode,
    lzma_stream_footer_encode, lzma_stream_header_encode,
};

const ENC_ACTIONS: [Action; 5] = [
    Action::Run,
    Action::SyncFlush,
    Action::FullFlush,
    Action::FullBarrier,
    Action::Finish,
];
const RAW_ACTIONS: [Action; 3] = [Action::Run, Action::SyncFlush, Action::Finish];
const ALONE_ACTIONS: [Action; 2] = [Action::Run, Action::Finish];

impl Stream {
    /// `lzma_stream_encoder`.
    pub fn stream_encoder(&mut self, filters: &[Filter], check: Check) -> Ret {
        self.end();
        match StreamEncoder::new(filters, check) {
            Ok(e) => {
                self.install(Box::new(e), &ENC_ACTIONS);
                Ret::Ok
            }
            Err(r) => r,
        }
    }

    /// `lzma_easy_encoder`.
    pub fn easy_encoder(&mut self, preset: u32, check: Check) -> Ret {
        match lzma_easy_preset(preset) {
            None => Ret::OptionsError,
            Some(f) => self.stream_encoder(&f, check),
        }
    }

    /// `lzma_alone_encoder`.
    pub fn alone_encoder(&mut self, options: &LzmaOptions) -> Ret {
        self.end();
        match AloneEncoder::new(options) {
            Ok(e) => {
                self.install(Box::new(e), &ALONE_ACTIONS);
                Ret::Ok
            }
            Err(r) => r,
        }
    }

    /// `lzma_raw_encoder`.
    pub fn raw_encoder(&mut self, filters: &[Filter]) -> Ret {
        self.end();
        match lzma_raw_encoder_init(filters) {
            Ok(e) => {
                self.install(e, &RAW_ACTIONS);
                Ret::Ok
            }
            Err(r) => r,
        }
    }
}
