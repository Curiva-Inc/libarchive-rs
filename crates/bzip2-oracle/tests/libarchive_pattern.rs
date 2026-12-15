//! libarchive's call patterns (archive_write_add_filter_bzip2.c /
//! archive_read_support_filter_bzip2.c) driven in lock-step against libbz2.so.1.
//!
//! Writer: `BZ2_bzCompressInit(level, 0, 0)`, repeated `BZ_RUN` with whatever
//! block the format layer hands over and a fixed-size output buffer, then
//! `BZ_FINISH` until `BZ_STREAM_END`.
//! Reader: `BZ2_bzDecompressInit(0, 0)`, `BZ2_bzDecompress` with the block the
//! previous filter provides and a fixed output buffer.

mod common;
use common::*;
use rs_bzip2 as rs;

const OUT_BUF: usize = 64 * 1024;

fn libarchive_write(data: &[u8], level: i32, in_chunk: usize, ctx: &str) -> Vec<u8> {
    let mut p = CPair::new(level, 0, ctx);
    let mut pos = 0;
    while pos < data.len() {
        let end = (pos + in_chunk).min(data.len());
        let mut window = &data[pos..end];
        while !window.is_empty() {
            let r = p.call(window, OUT_BUF, rs::BZ_RUN);
            assert_eq!(r.status, rs::BZ_RUN_OK, "[{ctx}]");
            window = &window[r.consumed..];
        }
        pos = end;
    }
    loop {
        let r = p.call(&[], OUT_BUF, rs::BZ_FINISH);
        match r.status {
            rs::BZ_FINISH_OK => {}
            rs::BZ_STREAM_END => break,
            s => panic!("[{ctx}] unexpected status {s}"),
        }
    }
    p.out.clone()
}

#[test]
fn writer_pattern_all_levels() {
    let data = mixed(1_500_000, 4242);
    for level in 1..=9 {
        for in_chunk in [512usize, 10240, 65536] {
            let ctx = format!("writer level={level} chunk={in_chunk}");
            let out = libarchive_write(&data, level, in_chunk, &ctx);
            for small in [false, true] {
                let (st, dec, _) = drive_decode(&out, small, 10240, OUT_BUF, &ctx);
                assert_eq!(st, rs::BZ_STREAM_END, "[{ctx}] small={small}");
                assert_eq!(dec, data, "[{ctx}] small={small}");
            }
        }
    }
}

#[test]
fn writer_pattern_empty_archive() {
    for level in [1, 9] {
        let out = libarchive_write(&[], level, 10240, "empty");
        assert_eq!(out.len(), 14);
    }
}

#[test]
fn reader_pattern_valid_truncated_trailing() {
    let data = mixed(700_000, 99);
    let comp = c_compress_all(&data, 9, 0);
    for small in [false, true] {
        for in_chunk in [1024usize, 10240, 65536, 1 << 20] {
            let ctx = format!("reader small={small} chunk={in_chunk}");
            let (st, dec, used) = drive_decode(&comp, small, in_chunk, OUT_BUF, &ctx);
            assert_eq!(st, rs::BZ_STREAM_END, "[{ctx}]");
            assert_eq!(dec, data);
            assert_eq!(used, comp.len());
            // trailing junk after the end-of-stream marker (tar padding etc.)
            let mut junk = comp.clone();
            junk.extend_from_slice(&[0u8; 512]);
            let (st, dec, used) = drive_decode(&junk, small, in_chunk, OUT_BUF, &ctx);
            assert_eq!(st, rs::BZ_STREAM_END, "[{ctx}] trailing");
            assert_eq!(dec, data);
            assert_eq!(used, comp.len());
            // truncated: libarchive sees BZ_OK then runs out of input
            for cut in [0usize, 3, 10, comp.len() / 2, comp.len() - 1] {
                let _ = drive_decode(&comp[..cut], small, in_chunk, OUT_BUF, &ctx);
            }
            // not bzip2 at all
            let _ = drive_decode(
                b"this is certainly not bzip2 data at all",
                small,
                in_chunk,
                OUT_BUF,
                &ctx,
            );
        }
    }
}
