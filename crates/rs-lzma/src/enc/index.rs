//! Single-stream Index bookkeeping and the Index encoder.
//! C: liblzma/common/{index.c (the parts the encoder uses), index.h, index_encoder.c}
use crate::common::crc32::lzma_crc32;
use crate::common::types::*;
use crate::common::vli::*;
use crate::dec::block_decoder::{INDEX_INDICATOR, UNPADDED_SIZE_MAX, UNPADDED_SIZE_MIN};

/// `vli_ceil4`.
fn vli_ceil4(vli: u64) -> u64 {
    (vli + 3) & !3u64
}

/// `index_size_unpadded`.
fn index_size_unpadded(count: u64, index_list_size: u64) -> u64 {
    1 + lzma_vli_size(count) as u64 + index_list_size + 4
}

/// `index_size`.
fn index_size(count: u64, index_list_size: u64) -> u64 {
    vli_ceil4(index_size_unpadded(count, index_list_size))
}

/// `index_file_size` for a single Stream with no padding. `None` stands for `LZMA_VLI_UNKNOWN`.
fn index_file_size(unpadded_sum: u64, record_count: u64, index_list_size: u64) -> Option<u64> {
    let mut file_size = 2 * LZMA_STREAM_HEADER_SIZE as u64 + vli_ceil4(unpadded_sum);
    if file_size > VLI_MAX {
        return None;
    }
    file_size += index_size(record_count, index_list_size);
    if file_size > VLI_MAX {
        return None;
    }
    Some(file_size)
}

/// `lzma_index` restricted to what the encoder needs: one Stream, no Stream Padding.
#[derive(Default)]
pub struct Index {
    /// `(unpadded_size, uncompressed_size)` of every Block.
    records: Vec<(u64, u64)>,
    /// `records[last].unpadded_sum` (`compressed_base + unpadded_size`), 0 when empty.
    last_unpadded_sum: u64,
    last_uncompressed_sum: u64,
    index_list_size: u64,
}

impl Index {
    /// `lzma_index_init`.
    pub fn new() -> Index {
        Index::default()
    }

    /// `lzma_index_block_count`.
    pub fn block_count(&self) -> u64 {
        self.records.len() as u64
    }

    /// `lzma_index_size`.
    pub fn size(&self) -> u64 {
        index_size(self.block_count(), self.index_list_size)
    }

    /// `lzma_index_padding_size`.
    pub fn padding_size(&self) -> u32 {
        ((4 - (index_size_unpadded(self.block_count(), self.index_list_size) & 3)) & 3) as u32
    }

    /// `lzma_index_append`.
    pub fn append(&mut self, unpadded_size: u64, uncompressed_size: u64) -> Ret {
        if !(UNPADDED_SIZE_MIN..=UNPADDED_SIZE_MAX).contains(&unpadded_size)
            || uncompressed_size > VLI_MAX
        {
            return Ret::ProgError;
        }
        let compressed_base = if self.records.is_empty() {
            0
        } else {
            vli_ceil4(self.last_unpadded_sum)
        };
        let uncompressed_base = self.last_uncompressed_sum;
        let add = (lzma_vli_size(unpadded_size) + lzma_vli_size(uncompressed_size)) as u64;
        if uncompressed_base + uncompressed_size > VLI_MAX {
            return Ret::DataError;
        }
        if compressed_base + unpadded_size > UNPADDED_SIZE_MAX {
            return Ret::DataError;
        }
        if index_file_size(
            compressed_base + unpadded_size,
            self.block_count() + 1,
            self.index_list_size + add,
        )
        .is_none()
        {
            return Ret::DataError;
        }
        if index_size(self.block_count() + 1, self.index_list_size + add) > LZMA_BACKWARD_SIZE_MAX {
            return Ret::DataError;
        }
        self.records.push((unpadded_size, uncompressed_size));
        self.last_unpadded_sum = compressed_base + unpadded_size;
        self.last_uncompressed_sum = uncompressed_base + uncompressed_size;
        self.index_list_size += add;
        Ret::Ok
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seq {
    Indicator,
    Count,
    Unpadded,
    Uncompressed,
    Next,
    Padding,
    Crc32,
}

/// `lzma_index_coder`. Takes ownership of the finished Index.
pub struct IndexEncoder {
    sequence: Seq,
    index: Index,
    next_record: usize,
    cur: (u64, u64),
    pos: usize,
    crc32: u32,
}

impl IndexEncoder {
    // C: index_encoder.c:index_encoder_reset
    pub fn new(index: Index) -> IndexEncoder {
        IndexEncoder {
            sequence: Seq::Indicator,
            index,
            next_record: 0,
            cur: (0, 0),
            pos: 0,
            crc32: 0,
        }
    }

    // C: index_encoder.c:index_encode (input is unused)
    pub fn code(&mut self, out: &mut [u8], out_pos: &mut usize) -> Ret {
        let out_start = *out_pos;
        let mut ret = Ret::Ok;
        while *out_pos < out.len() {
            match self.sequence {
                Seq::Indicator => {
                    out[*out_pos] = INDEX_INDICATOR;
                    *out_pos += 1;
                    self.sequence = Seq::Count;
                }
                Seq::Count => {
                    let count = self.index.block_count();
                    ret = lzma_vli_encode(count, &mut self.pos, out, out_pos);
                    if ret != Ret::StreamEnd {
                        break;
                    }
                    ret = Ret::Ok;
                    self.pos = 0;
                    self.sequence = Seq::Next;
                }
                Seq::Next => {
                    if self.next_record >= self.index.records.len() {
                        self.pos = self.index.padding_size() as usize;
                        self.sequence = Seq::Padding;
                        continue;
                    }
                    self.cur = self.index.records[self.next_record];
                    self.next_record += 1;
                    self.sequence = Seq::Unpadded;
                }
                Seq::Unpadded | Seq::Uncompressed => {
                    let size = if self.sequence == Seq::Unpadded {
                        self.cur.0
                    } else {
                        self.cur.1
                    };
                    ret = lzma_vli_encode(size, &mut self.pos, out, out_pos);
                    if ret != Ret::StreamEnd {
                        break;
                    }
                    ret = Ret::Ok;
                    self.pos = 0;
                    self.sequence = if self.sequence == Seq::Unpadded {
                        Seq::Uncompressed
                    } else {
                        Seq::Next
                    };
                }
                Seq::Padding => {
                    if self.pos > 0 {
                        self.pos -= 1;
                        out[*out_pos] = 0;
                        *out_pos += 1;
                        continue;
                    }
                    self.crc32 = lzma_crc32(&out[out_start..*out_pos], self.crc32);
                    self.sequence = Seq::Crc32;
                }
                Seq::Crc32 => {
                    loop {
                        if *out_pos == out.len() {
                            return Ret::Ok;
                        }
                        out[*out_pos] = ((self.crc32 >> (self.pos * 8)) & 0xFF) as u8;
                        *out_pos += 1;
                        self.pos += 1;
                        if self.pos >= 4 {
                            break;
                        }
                    }
                    return Ret::StreamEnd;
                }
            }
        }
        let used = *out_pos - out_start;
        if used > 0 {
            self.crc32 = lzma_crc32(&out[out_start..*out_pos], self.crc32);
        }
        ret
    }
}
