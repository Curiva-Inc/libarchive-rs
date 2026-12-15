//! Alignment-agnostic byte-stream encode/decode helpers.
//!
//! C: libarchive/archive_endian.h (`archive_le16dec`, `archive_be32enc`, ...).
//!
//! Slice arguments must be at least as long as the integer being read or
//! written; a shorter slice panics (the C reads/writes past the buffer there,
//! which is a caller bug, never a data-dependent condition).

// C: libarchive/archive_endian.h:61
#[inline]
pub fn archive_be16dec(p: &[u8]) -> u16 {
    (u16::from(p[0]) << 8) | u16::from(p[1])
}

// C: libarchive/archive_endian.h:74
#[inline]
pub fn archive_be32dec(p: &[u8]) -> u32 {
    (u32::from(p[0]) << 24) | (u32::from(p[1]) << 16) | (u32::from(p[2]) << 8) | u32::from(p[3])
}

// C: libarchive/archive_endian.h:90
#[inline]
pub fn archive_be64dec(p: &[u8]) -> u64 {
    (u64::from(archive_be32dec(p)) << 32) | u64::from(archive_be32dec(&p[4..]))
}

// C: libarchive/archive_endian.h:97
#[inline]
pub fn archive_le16dec(p: &[u8]) -> u16 {
    (u16::from(p[1]) << 8) | u16::from(p[0])
}

// C: libarchive/archive_endian.h:110
#[inline]
pub fn archive_le32dec(p: &[u8]) -> u32 {
    (u32::from(p[3]) << 24) | (u32::from(p[2]) << 16) | (u32::from(p[1]) << 8) | u32::from(p[0])
}

// C: libarchive/archive_endian.h:126
#[inline]
pub fn archive_le64dec(p: &[u8]) -> u64 {
    (u64::from(archive_le32dec(&p[4..])) << 32) | u64::from(archive_le32dec(p))
}

// C: libarchive/archive_endian.h:133
#[inline]
pub fn archive_be16enc(p: &mut [u8], u: u16) {
    p[0] = (u >> 8) as u8;
    p[1] = u as u8;
}

// C: libarchive/archive_endian.h:142
#[inline]
pub fn archive_be32enc(p: &mut [u8], u: u32) {
    p[0] = (u >> 24) as u8;
    p[1] = (u >> 16) as u8;
    p[2] = (u >> 8) as u8;
    p[3] = u as u8;
}

// C: libarchive/archive_endian.h:152
#[inline]
pub fn archive_be64enc(p: &mut [u8], u: u64) {
    archive_be32enc(p, (u >> 32) as u32);
    archive_be32enc(&mut p[4..], (u & 0xffff_ffff) as u32);
}

// C: libarchive/archive_endian.h:160
#[inline]
pub fn archive_le16enc(p: &mut [u8], u: u16) {
    p[0] = u as u8;
    p[1] = (u >> 8) as u8;
}

// C: libarchive/archive_endian.h:169
#[inline]
pub fn archive_le32enc(p: &mut [u8], u: u32) {
    p[0] = u as u8;
    p[1] = (u >> 8) as u8;
    p[2] = (u >> 16) as u8;
    p[3] = (u >> 24) as u8;
}

// C: libarchive/archive_endian.h:179
#[inline]
pub fn archive_le64enc(p: &mut [u8], u: u64) {
    archive_le32enc(p, (u & 0xffff_ffff) as u32);
    archive_le32enc(&mut p[4..], (u >> 32) as u32);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut b = [0u8; 8];
        archive_le64enc(&mut b, 0x0102_0304_0506_0708);
        assert_eq!(b, [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(archive_le64dec(&b), 0x0102_0304_0506_0708);
        assert_eq!(archive_be64dec(&b), 0x0807_0605_0403_0201);
        archive_be64enc(&mut b, 0x0102_0304_0506_0708);
        assert_eq!(b, [1, 2, 3, 4, 5, 6, 7, 8]);
        archive_be32enc(&mut b, 0xdead_beef);
        assert_eq!(archive_be32dec(&b), 0xdead_beef);
        assert_eq!(archive_le32dec(&b), 0xefbe_adde);
        archive_le16enc(&mut b, 0xabcd);
        assert_eq!(archive_le16dec(&b), 0xabcd);
        assert_eq!(archive_be16dec(&b), 0xcdab);
        archive_be16enc(&mut b, 0xabcd);
        assert_eq!(&b[..2], &[0xab, 0xcd]);
        archive_le32enc(&mut b, 0x0102_0304);
        assert_eq!(&b[..4], &[4, 3, 2, 1]);
    }
}
