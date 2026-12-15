//! CRC64 (ECMA-182, reflected), `lzma_crc64`.
const POLY: u64 = 0xC96C_5795_D787_0F42;
const fn make_table() -> [[u64; 256]; 4] {
    let mut t = [[0u64; 256]; 4];
    let mut i = 0;
    while i < 256 {
        let mut r = i as u64;
        let mut k = 0;
        while k < 8 {
            r = if r & 1 != 0 { (r >> 1) ^ POLY } else { r >> 1 };
            k += 1;
        }
        t[0][i] = r;
        i += 1;
    }
    let mut s = 1;
    while s < 4 {
        let mut i = 0;
        while i < 256 {
            let p = t[s - 1][i];
            t[s][i] = (p >> 8) ^ t[0][(p & 0xFF) as usize];
            i += 1;
        }
        s += 1;
    }
    t
}
static TABLE: [[u64; 256]; 4] = make_table();

/// `lzma_crc64(buf, size, crc)`.
pub fn lzma_crc64(buf: &[u8], crc: u64) -> u64 {
    let mut crc = !crc;
    let mut chunks = buf.chunks_exact(4);
    for c in &mut chunks {
        let a = crc ^ u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64;
        crc = TABLE[3][(a & 0xFF) as usize]
            ^ TABLE[2][((a >> 8) & 0xFF) as usize]
            ^ TABLE[1][((a >> 16) & 0xFF) as usize]
            ^ TABLE[0][((a >> 24) & 0xFF) as usize]
            ^ (a >> 32);
    }
    for &b in chunks.remainder() {
        crc = TABLE[0][((crc ^ b as u64) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}
