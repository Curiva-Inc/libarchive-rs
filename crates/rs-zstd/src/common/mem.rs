//! Little-endian memory helpers and bit tricks (C: lib/common/mem.h, bits.h).

#[inline]
pub fn read_le16(b: &[u8], pos: usize) -> u16 {
    u16::from_le_bytes([b[pos], b[pos + 1]])
}

#[inline]
pub fn read_le32(b: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes([b[pos], b[pos + 1], b[pos + 2], b[pos + 3]])
}

#[inline]
pub fn read_le64(b: &[u8], pos: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[pos..pos + 8]);
    u64::from_le_bytes(a)
}

#[inline]
pub fn read_be32(b: &[u8], pos: usize) -> u32 {
    u32::from_be_bytes([b[pos], b[pos + 1], b[pos + 2], b[pos + 3]])
}

#[inline]
pub fn write_le16(b: &mut [u8], pos: usize, v: u16) {
    b[pos..pos + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn write_le32(b: &mut [u8], pos: usize, v: u32) {
    b[pos..pos + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn write_le64(b: &mut [u8], pos: usize, v: u64) {
    b[pos..pos + 8].copy_from_slice(&v.to_le_bytes());
}

/// C: ZSTD_highbit32 (input must be non-zero).
#[inline]
pub fn highbit32(v: u32) -> u32 {
    31 - v.leading_zeros()
}

/// C: ZSTD_countTrailingZeros32.
#[inline]
pub fn count_trailing_zeros32(v: u32) -> u32 {
    v.trailing_zeros()
}
