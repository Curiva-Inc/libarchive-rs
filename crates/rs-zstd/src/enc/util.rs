//! Small helpers shared by the encoder modules (C: mem.h, bits.h).

#[inline(always)]
pub fn highbit32(v: u32) -> u32 {
    debug_assert!(v != 0);
    31 - v.leading_zeros()
}

#[inline(always)]
pub fn rd16(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes([b[p], b[p + 1]])
}

#[inline(always)]
pub fn rd32(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]])
}

#[inline(always)]
pub fn rd64(b: &[u8], p: usize) -> u64 {
    let s: [u8; 8] = b[p..p + 8].try_into().unwrap();
    u64::from_le_bytes(s)
}

#[inline(always)]
pub fn wr16(b: &mut [u8], p: usize, v: u16) {
    b[p..p + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline(always)]
pub fn wr24(b: &mut [u8], p: usize, v: u32) {
    b[p..p + 3].copy_from_slice(&v.to_le_bytes()[..3]);
}

#[inline(always)]
pub fn wr32(b: &mut [u8], p: usize, v: u32) {
    b[p..p + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline(always)]
pub fn wr64(b: &mut [u8], p: usize, v: u64) {
    b[p..p + 8].copy_from_slice(&v.to_le_bytes());
}

/// C: ZSTD_NbCommonBytes semantic over two slices; number of equal leading bytes
/// of `a[ia..ia+limit]` and `b[ib..ib+limit]`.
#[inline]
pub fn common_prefix(a: &[u8], ia: usize, b: &[u8], ib: usize, limit: usize) -> usize {
    let mut n = 0usize;
    while n + 8 <= limit {
        let x = rd64(a, ia + n) ^ rd64(b, ib + n);
        if x != 0 {
            return n + (x.trailing_zeros() >> 3) as usize;
        }
        n += 8;
    }
    while n < limit && a[ia + n] == b[ib + n] {
        n += 1;
    }
    n
}
