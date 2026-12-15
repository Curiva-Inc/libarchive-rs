//! CRC32 (IEEE 802.3, reflected), `lzma_crc32`.
const fn make_table() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut r = i as u32;
        let mut k = 0;
        while k < 8 {
            r = if r & 1 != 0 {
                (r >> 1) ^ 0xEDB8_8320
            } else {
                r >> 1
            };
            k += 1;
        }
        t[0][i] = r;
        i += 1;
    }
    let mut s = 1;
    while s < 8 {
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
static TABLE: [[u32; 256]; 8] = make_table();

/// `lzma_crc32(buf, size, crc)`.
pub fn lzma_crc32(buf: &[u8], crc: u32) -> u32 {
    let mut crc = !crc;
    let mut chunks = buf.chunks_exact(8);
    for c in &mut chunks {
        let a = u32::from_le_bytes([c[0], c[1], c[2], c[3]]) ^ crc;
        let b = u32::from_le_bytes([c[4], c[5], c[6], c[7]]);
        crc = TABLE[7][(a & 0xFF) as usize]
            ^ TABLE[6][((a >> 8) & 0xFF) as usize]
            ^ TABLE[5][((a >> 16) & 0xFF) as usize]
            ^ TABLE[4][(a >> 24) as usize]
            ^ TABLE[3][(b & 0xFF) as usize]
            ^ TABLE[2][((b >> 8) & 0xFF) as usize]
            ^ TABLE[1][((b >> 16) & 0xFF) as usize]
            ^ TABLE[0][(b >> 24) as usize];
    }
    for &b in chunks.remainder() {
        crc = TABLE[0][((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}
