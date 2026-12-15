// Port of zlib 1.3.1 compress.c (Copyright (C) 1995-2005, 2014, 2016 Jean-loup Gailly, Mark Adler).
use crate::consts::*;
use crate::deflate::Deflater;

/// C: `compress2`. `dest` is the destination buffer (its length is the C `*destLen` on entry); returns
/// (ret, number of bytes written, i.e. the C `*destLen` on exit).
pub fn compress2(dest: &mut [u8], source: &[u8], level: i32) -> (i32, usize) {
    let max: usize = u32::MAX as usize;
    let mut left = dest.len();
    let mut source_len = source.len();
    let mut stream = match Deflater::new(
        level,
        Z_DEFLATED,
        MAX_WBITS,
        DEF_MEM_LEVEL,
        Z_DEFAULT_STRATEGY,
    ) {
        Ok(s) => s,
        Err(e) => return (e, 0),
    };
    let (mut opos, mut ipos) = (0usize, 0usize);
    let mut avail_out = 0usize;
    let mut avail_in = 0usize;
    let mut err;
    loop {
        if avail_out == 0 {
            avail_out = left.min(max);
            left -= avail_out;
        }
        if avail_in == 0 {
            avail_in = source_len.min(max);
            source_len -= avail_in;
        }
        let flush = if source_len != 0 {
            Z_NO_FLUSH
        } else {
            Z_FINISH
        };
        let (e, ci, co) = stream.deflate(
            &source[ipos..ipos + avail_in],
            &mut dest[opos..opos + avail_out],
            flush,
        );
        err = e;
        ipos += ci;
        avail_in -= ci;
        opos += co;
        avail_out -= co;
        if err != Z_OK {
            break;
        }
    }
    let total = stream.total_out() as usize;
    stream.end();
    (if err == Z_STREAM_END { Z_OK } else { err }, total)
}

/// C: `compress` (level Z_DEFAULT_COMPRESSION)
pub fn compress(dest: &mut [u8], source: &[u8]) -> (i32, usize) {
    compress2(dest, source, Z_DEFAULT_COMPRESSION)
}

/// C: `compressBound`
pub fn compress_bound(source_len: u64) -> u64 {
    source_len + (source_len >> 12) + (source_len >> 14) + (source_len >> 25) + 13
}
