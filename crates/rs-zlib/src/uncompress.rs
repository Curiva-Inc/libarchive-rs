// Port of zlib 1.3.1 uncompr.c (Copyright (C) 1995-2003, 2010, 2014, 2016 Jean-loup Gailly, Mark Adler;
// zlib licence, see LICENSE.zlib).
use crate::consts::*;
use crate::inflate::Inflater;

/// C: uncompr.c:uncompress2. `dest_cap` is `*destLen` on entry. Returns (ret, the output bytes (`*destLen` on
/// return), source bytes consumed (`*sourceLen` on return)).
pub fn uncompress2(source: &[u8], dest_cap: usize) -> (i32, Vec<u8>, usize) {
    let max = u32::MAX as u64;
    let mut len = source.len() as u64;
    let mut buf = [0u8; 1]; // for detection of incomplete stream when *destLen == 0
    let use_buf = dest_cap == 0;
    let mut dest = vec![0u8; if use_buf { 0 } else { dest_cap }];
    let mut left: u64 = if use_buf { 1 } else { dest_cap as u64 };

    let mut strm = match Inflater::new(15) {
        Ok(s) => s,
        Err(e) => return (e, Vec::new(), source.len()),
    };

    let mut in_pos = 0usize; // next_in offset
    let mut avail_in = 0u64;
    let mut out_pos = 0usize; // next_out offset
    let mut avail_out = 0u64;
    let mut err;
    loop {
        if avail_out == 0 {
            avail_out = if left > max { max } else { left };
            left -= avail_out;
        }
        if avail_in == 0 {
            avail_in = if len > max { max } else { len };
            len -= avail_in;
        }
        let inp = &source[in_pos..in_pos + avail_in as usize];
        let (r, used_in, used_out) = if use_buf {
            strm.inflate(
                inp,
                &mut buf[out_pos..out_pos + avail_out as usize],
                Z_NO_FLUSH,
            )
        } else {
            strm.inflate(
                inp,
                &mut dest[out_pos..out_pos + avail_out as usize],
                Z_NO_FLUSH,
            )
        };
        err = r;
        in_pos += used_in;
        avail_in -= used_in as u64;
        out_pos += used_out;
        avail_out -= used_out as u64;
        if err != Z_OK {
            break;
        }
    }

    let consumed = source.len() as u64 - (len + avail_in);
    let mut dest_len = 0usize;
    if !use_buf {
        dest_len = strm.total_out() as usize;
    } else if strm.total_out() != 0 && err == Z_BUF_ERROR {
        left = 1;
    }
    dest.truncate(dest_len);
    let ret = if err == Z_STREAM_END {
        Z_OK
    } else if err == Z_NEED_DICT || (err == Z_BUF_ERROR && left + avail_out != 0) {
        Z_DATA_ERROR
    } else {
        err
    };
    (ret, dest, consumed as usize)
}

/// C: uncompr.c:uncompress
pub fn uncompress(source: &[u8], dest_cap: usize) -> (i32, Vec<u8>) {
    let (r, d, _) = uncompress2(source, dest_cap);
    (r, d)
}
