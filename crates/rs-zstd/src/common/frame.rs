//! Frame header types (C: zstd.h `ZSTD_frameHeader`, `ZSTD_format_e`, `ZSTD_frameType_e`).

/// C: `ZSTD_frameType_e`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FrameType {
    #[default]
    Frame = 0,
    Skippable = 1,
}

/// C: `ZSTD_format_e`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Format {
    /// Standard format with magic number.
    #[default]
    Zstd1 = 0,
    /// Magicless variant (`ZSTD_f_zstd1_magicless`).
    Zstd1Magicless = 1,
}

/// C: `ZSTD_frameHeader`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameHeader {
    /// `ZSTD_CONTENTSIZE_UNKNOWN` when absent; for skippable frames, the user data size.
    pub frame_content_size: u64,
    pub window_size: u64,
    pub block_size_max: u32,
    pub frame_type: FrameType,
    pub header_size: u32,
    /// Dictionary id from the frame header (0 when absent or for skippable frames).
    pub dict_id: u32,
    pub checksum_flag: bool,
}
