//! CRC-32 helpers.
//!
//! C: libarchive/archive_crc32.h (the in-tree fallback used when zlib is not
//! available) plus the zlib `crc32()` that every reader calls otherwise.
//!
//! [`crc32`] is the zlib-compatible entry point and is a thin wrapper over
//! `rs_zlib::crc32`.  [`crc32_intree`] is a faithful port of the in-tree
//! variant (including its `unsigned long` accumulator); the two agree for any
//! 32-bit starting value.

/// zlib-compatible `crc32(crc, buf, len)`.
#[inline]
pub fn crc32(crc: u32, buf: &[u8]) -> u32 {
    rs_zlib::crc32(crc, buf)
}

const fn make_table() -> [u64; 256] {
    let mut t = [0u64; 256];
    let mut b = 0usize;
    while b < 256 {
        let mut crc2 = b as u64;
        let mut i = 8;
        while i > 0 {
            if crc2 & 1 != 0 {
                crc2 = (crc2 >> 1) ^ 0xedb8_8320;
            } else {
                crc2 >>= 1;
            }
            i -= 1;
        }
        t[b] = crc2;
        b += 1;
    }
    t
}

static CRC_TBL: [u64; 256] = make_table();

/// The in-tree `crc32()` of `archive_crc32.h`: `unsigned long` in and out
/// (64-bit on LP64 Linux); `None` models the C `NULL` buffer and returns 0.
// C: libarchive/archive_crc32.h:41 (crc32)
pub fn crc32_intree(crc: u64, buf: Option<&[u8]>) -> u64 {
    let Some(buf) = buf else {
        return 0;
    };
    let mut crc = crc ^ 0xffff_ffff;
    for &b in buf {
        crc = CRC_TBL[((crc ^ u64::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc ^ 0xffff_ffff
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agree_with_zlib() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for n in [0usize, 1, 7, 8, 9, 999, 1000] {
            let a = crc32(0, &data[..n]);
            let b = crc32_intree(0, Some(&data[..n]));
            assert_eq!(u64::from(a), b);
        }
        assert_eq!(crc32(0, b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32_intree(0, None), 0);
    }
}
