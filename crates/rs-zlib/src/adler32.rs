// Port of zlib 1.3.1 adler32.c (Copyright (C) 1995-2011, 2016 Mark Adler; zlib licence, see LICENSE.zlib).

const BASE: u64 = 65521;
const NMAX: usize = 5552;

// C: adler32.c:adler32_z. `None` is the C `Z_NULL` buffer (returns the initial value 1).
pub fn adler32_z(adler: u32, buf: Option<&[u8]>) -> u32 {
    let mut sum2 = ((adler >> 16) & 0xffff) as u64;
    let mut adler = (adler & 0xffff) as u64;
    // in case user likes doing a byte at a time, keep it fast
    if let Some(&[b]) = buf {
        adler += b as u64;
        if adler >= BASE {
            adler -= BASE;
        }
        sum2 += adler;
        if sum2 >= BASE {
            sum2 -= BASE;
        }
        return (adler | (sum2 << 16)) as u32;
    }
    let Some(mut buf) = buf else {
        return 1;
    };
    // in case short lengths are provided, keep it somewhat fast
    if buf.len() < 16 {
        for &b in buf {
            adler += b as u64;
            sum2 += adler;
        }
        if adler >= BASE {
            adler -= BASE;
        }
        sum2 %= BASE;
        return (adler | (sum2 << 16)) as u32;
    }
    // do length NMAX blocks -- requires just one modulo operation
    while buf.len() >= NMAX {
        let (blk, rest) = buf.split_at(NMAX);
        for &b in blk {
            adler += b as u64;
            sum2 += adler;
        }
        adler %= BASE;
        sum2 %= BASE;
        buf = rest;
    }
    // do remaining bytes (less than NMAX, still just one modulo)
    if !buf.is_empty() {
        for &b in buf {
            adler += b as u64;
            sum2 += adler;
        }
        adler %= BASE;
        sum2 %= BASE;
    }
    (adler | (sum2 << 16)) as u32
}

// C: adler32.c:adler32
pub fn adler32(adler: u32, buf: &[u8]) -> u32 {
    adler32_z(adler, Some(buf))
}

// C: adler32.c:adler32_combine_ (len2 < 0 returns an invalid value as a debugging clue)
pub fn adler32_combine(adler1: u32, adler2: u32, len2: i64) -> u32 {
    if len2 < 0 {
        return 0xffff_ffff;
    }
    let rem = len2 as u64 % BASE;
    let mut sum1 = (adler1 & 0xffff) as u64;
    let mut sum2 = (rem * sum1) % BASE;
    sum1 += (adler2 & 0xffff) as u64 + BASE - 1;
    sum2 += ((adler1 >> 16) & 0xffff) as u64 + ((adler2 >> 16) & 0xffff) as u64 + BASE - rem;
    if sum1 >= BASE {
        sum1 -= BASE;
    }
    if sum1 >= BASE {
        sum1 -= BASE;
    }
    if sum2 >= (BASE << 1) {
        sum2 -= BASE << 1;
    }
    if sum2 >= BASE {
        sum2 -= BASE;
    }
    (sum1 | (sum2 << 16)) as u32
}
