// Port of zlib 1.3.1 crc32.c (Copyright (C) 1995-2022 Mark Adler; zlib licence, see LICENSE.zlib).
// The C computes the same function with a braided / hardware-accelerated inner loop; here a plain table is used.

const POLY: u32 = 0xedb8_8320;

const fn make_crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut p = i as u32;
        let mut j = 0;
        while j < 8 {
            p = if p & 1 != 0 { (p >> 1) ^ POLY } else { p >> 1 };
            j += 1;
        }
        t[i] = p;
        i += 1;
    }
    t
}

static CRC_TABLE: [u32; 256] = make_crc_table();

// C: crc32.c:multmodp. Requires that `a` is not zero.
fn multmodp(a: u32, mut b: u32) -> u32 {
    let mut m = 1u32 << 31;
    let mut p = 0u32;
    loop {
        if a & m != 0 {
            p ^= b;
            if a & (m - 1) == 0 {
                break;
            }
        }
        m >>= 1;
        b = if b & 1 != 0 { (b >> 1) ^ POLY } else { b >> 1 };
    }
    p
}

fn x2n_table() -> [u32; 32] {
    let mut t = [0u32; 32];
    let mut p = 1u32 << 30; // x^1
    t[0] = p;
    for e in t.iter_mut().skip(1) {
        p = multmodp(p, p);
        *e = p;
    }
    t
}

// C: crc32.c:x2nmodp
fn x2nmodp(mut n: i64, mut k: u32) -> u32 {
    let tbl = x2n_table();
    let mut p = 1u32 << 31; // x^0 == 1
    while n != 0 {
        if n & 1 != 0 {
            p = multmodp(tbl[(k & 31) as usize], p);
        }
        n >>= 1;
        k += 1;
    }
    p
}

// C: crc32.c:crc32_z. `None` is the C `Z_NULL` buffer (returns the initial value 0).
pub fn crc32_z(crc: u32, buf: Option<&[u8]>) -> u32 {
    let Some(buf) = buf else {
        return 0;
    };
    let mut c = !crc;
    for &b in buf {
        c = (c >> 8) ^ CRC_TABLE[((c ^ b as u32) & 0xff) as usize];
    }
    !c
}

// C: crc32.c:crc32
pub fn crc32(crc: u32, buf: &[u8]) -> u32 {
    crc32_z(crc, Some(buf))
}

// C: crc32.c:crc32_combine64
pub fn crc32_combine(crc1: u32, crc2: u32, len2: i64) -> u32 {
    multmodp(x2nmodp(len2, 3), crc1) ^ crc2
}

// C: crc32.c:crc32_combine_gen64
pub fn crc32_combine_gen(len2: i64) -> u32 {
    x2nmodp(len2, 3)
}

// C: crc32.c:crc32_combine_op
pub fn crc32_combine_op(crc1: u32, crc2: u32, op: u32) -> u32 {
    multmodp(op, crc1) ^ crc2
}

/// The table the C exposes through `get_crc_table()`.
pub fn get_crc_table() -> &'static [u32; 256] {
    &CRC_TABLE
}
