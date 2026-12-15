//! `common/index_hash.c` (decoder side: validates the Index against the Blocks that were decoded).
use super::block_decoder::*;
use crate::common::check::CheckState;
use crate::common::crc32::lzma_crc32;
use crate::common::types::*;
use crate::common::vli::*;

const CHECK_BEST: Check = Check::SHA256;

fn vli_ceil4(v: u64) -> u64 {
    v.wrapping_add(3) & !3u64
}
fn index_size_unpadded(count: u64, index_list_size: u64) -> u64 {
    1 + lzma_vli_size(count) as u64 + index_list_size + 4
}
/// `index_size`.
pub fn index_size(count: u64, index_list_size: u64) -> u64 {
    vli_ceil4(index_size_unpadded(count, index_list_size))
}
fn index_stream_size(blocks_size: u64, count: u64, index_list_size: u64) -> u64 {
    (LZMA_STREAM_HEADER_SIZE as u64)
        .wrapping_add(blocks_size)
        .wrapping_add(index_size(count, index_list_size))
        .wrapping_add(LZMA_STREAM_HEADER_SIZE as u64)
}

#[derive(Clone)]
struct Info {
    blocks_size: u64,
    uncompressed_size: u64,
    count: u64,
    index_list_size: u64,
    check: CheckState,
}

impl Info {
    fn new() -> Info {
        Info {
            blocks_size: 0,
            uncompressed_size: 0,
            count: 0,
            index_list_size: 0,
            check: CheckState::new(CHECK_BEST),
        }
    }
    fn append(&mut self, unpadded_size: u64, uncompressed_size: u64) {
        self.blocks_size = self.blocks_size.wrapping_add(vli_ceil4(unpadded_size));
        self.uncompressed_size = self.uncompressed_size.wrapping_add(uncompressed_size);
        self.index_list_size +=
            lzma_vli_size(unpadded_size) as u64 + lzma_vli_size(uncompressed_size) as u64;
        self.count += 1;
        let mut sizes = [0u8; 16];
        sizes[..8].copy_from_slice(&unpadded_size.to_le_bytes());
        sizes[8..].copy_from_slice(&uncompressed_size.to_le_bytes());
        self.check.update(CHECK_BEST, &sizes);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seq {
    Block,
    Count,
    Unpadded,
    Uncompressed,
    PaddingInit,
    Padding,
    Crc32,
}

/// `lzma_index_hash`.
pub struct IndexHash {
    sequence: Seq,
    blocks: Info,
    records: Info,
    remaining: u64,
    unpadded_size: u64,
    uncompressed_size: u64,
    pos: usize,
    crc32: u32,
}

impl IndexHash {
    /// `lzma_index_hash_init`.
    pub fn new() -> IndexHash {
        IndexHash {
            sequence: Seq::Block,
            blocks: Info::new(),
            records: Info::new(),
            remaining: 0,
            unpadded_size: 0,
            uncompressed_size: 0,
            pos: 0,
            crc32: 0,
        }
    }

    /// `lzma_index_hash_size`.
    pub fn size(&self) -> u64 {
        index_size(self.blocks.count, self.blocks.index_list_size)
    }

    /// `lzma_index_hash_append`.
    pub fn append(&mut self, unpadded_size: u64, uncompressed_size: u64) -> Ret {
        if self.sequence != Seq::Block
            || unpadded_size < UNPADDED_SIZE_MIN
            || unpadded_size > UNPADDED_SIZE_MAX
            || uncompressed_size > VLI_MAX
        {
            return Ret::ProgError;
        }
        self.blocks.append(unpadded_size, uncompressed_size);
        if self.blocks.blocks_size > VLI_MAX
            || self.blocks.uncompressed_size > VLI_MAX
            || index_size(self.blocks.count, self.blocks.index_list_size) > LZMA_BACKWARD_SIZE_MAX
            || index_stream_size(
                self.blocks.blocks_size,
                self.blocks.count,
                self.blocks.index_list_size,
            ) > VLI_MAX
        {
            return Ret::DataError;
        }
        Ret::Ok
    }

    /// `lzma_index_hash_decode`.
    pub fn decode(&mut self, input: &[u8], in_pos: &mut usize) -> Ret {
        let in_size = input.len();
        if *in_pos >= in_size {
            return Ret::BufError;
        }
        let in_start = *in_pos;
        let mut ret = Ret::Ok;
        while *in_pos < in_size {
            match self.sequence {
                Seq::Block => {
                    let b = input[*in_pos];
                    *in_pos += 1;
                    if b != INDEX_INDICATOR {
                        return Ret::DataError;
                    }
                    self.sequence = Seq::Count;
                }
                Seq::Count => {
                    ret = lzma_vli_decode(&mut self.remaining, &mut self.pos, input, in_pos);
                    if ret != Ret::StreamEnd {
                        break;
                    }
                    if self.remaining != self.blocks.count {
                        return Ret::DataError;
                    }
                    ret = Ret::Ok;
                    self.pos = 0;
                    self.sequence = if self.remaining == 0 {
                        Seq::PaddingInit
                    } else {
                        Seq::Unpadded
                    };
                }
                Seq::Unpadded | Seq::Uncompressed => {
                    let is_unpadded = self.sequence == Seq::Unpadded;
                    let size = if is_unpadded {
                        &mut self.unpadded_size
                    } else {
                        &mut self.uncompressed_size
                    };
                    ret = lzma_vli_decode(size, &mut self.pos, input, in_pos);
                    if ret != Ret::StreamEnd {
                        break;
                    }
                    ret = Ret::Ok;
                    self.pos = 0;
                    if is_unpadded {
                        if self.unpadded_size < UNPADDED_SIZE_MIN
                            || self.unpadded_size > UNPADDED_SIZE_MAX
                        {
                            return Ret::DataError;
                        }
                        self.sequence = Seq::Uncompressed;
                    } else {
                        let (u, c) = (self.unpadded_size, self.uncompressed_size);
                        self.records.append(u, c);
                        if self.blocks.blocks_size < self.records.blocks_size
                            || self.blocks.uncompressed_size < self.records.uncompressed_size
                            || self.blocks.index_list_size < self.records.index_list_size
                        {
                            return Ret::DataError;
                        }
                        self.remaining -= 1;
                        self.sequence = if self.remaining == 0 {
                            Seq::PaddingInit
                        } else {
                            Seq::Unpadded
                        };
                    }
                }
                Seq::PaddingInit | Seq::Padding => {
                    if self.sequence == Seq::PaddingInit {
                        self.pos = (4u64.wrapping_sub(index_size_unpadded(
                            self.records.count,
                            self.records.index_list_size,
                        )) & 3) as usize;
                        self.sequence = Seq::Padding;
                    }
                    if self.pos > 0 {
                        self.pos -= 1;
                        let b = input[*in_pos];
                        *in_pos += 1;
                        if b != 0x00 {
                            return Ret::DataError;
                        }
                        continue;
                    }
                    if self.blocks.blocks_size != self.records.blocks_size
                        || self.blocks.uncompressed_size != self.records.uncompressed_size
                        || self.blocks.index_list_size != self.records.index_list_size
                    {
                        return Ret::DataError;
                    }
                    self.blocks.check.finish(CHECK_BEST);
                    self.records.check.finish(CHECK_BEST);
                    if self.blocks.check.buffer[..32] != self.records.check.buffer[..32] {
                        return Ret::DataError;
                    }
                    self.crc32 = lzma_crc32(&input[in_start..*in_pos], self.crc32);
                    self.sequence = Seq::Crc32;
                    // fallthrough to Crc32 handling on the next loop iteration (`while *in_pos < in_size` is
                    // re-checked exactly like the C `switch` re-entry would NOT do: the C falls through
                    // directly), so handle it inline.
                    return self.crc32_step(input, in_pos);
                }
                Seq::Crc32 => {
                    return self.crc32_step(input, in_pos);
                }
            }
        }
        let in_used = *in_pos - in_start;
        if in_used > 0 {
            self.crc32 = lzma_crc32(&input[in_start..in_start + in_used], self.crc32);
        }
        ret
    }

    fn crc32_step(&mut self, input: &[u8], in_pos: &mut usize) -> Ret {
        loop {
            if *in_pos == input.len() {
                return Ret::Ok;
            }
            let expected = ((self.crc32 >> (self.pos * 8)) & 0xFF) as u8;
            let b = input[*in_pos];
            *in_pos += 1;
            if expected != b {
                return Ret::DataError;
            }
            self.pos += 1;
            if self.pos >= 4 {
                break;
            }
        }
        Ret::StreamEnd
    }
}

impl Default for IndexHash {
    fn default() -> Self {
        IndexHash::new()
    }
}
