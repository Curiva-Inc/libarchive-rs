//! Table-level differential tests: every byte / byte pair / code point of every
//! implemented charset, converted by the C `archive_string.c` and by
//! `rs_charset`.

mod common;
use common::*;

fn run_parallel<F: Fn(&str) + Sync>(names: &[&str], f: F) {
    std::thread::scope(|s| {
        for n in names {
            let f = &f;
            s.spawn(move || f(n));
        }
    });
}

/// Every byte value alone and in one long string, charset -> UTF-8.
#[test]
fn single_bytes_to_utf8() {
    let mut all: Vec<&str> = SBCS.to_vec();
    all.extend(MBCS);
    run_parallel(&all, |cs| {
        for be in [false, true] {
            let mut p = make_pair("UTF-8", cs, Dir::From, be).unwrap();
            for b in 1..=255u8 {
                p.check(&[b]);
            }
            let s: Vec<u8> = (1..=255u8).collect();
            p.check(&s);
            let s: Vec<u8> = (1..=255u8).rev().collect();
            p.check(&s);
        }
    });
}

/// Every code point, UTF-8 -> charset, one string per code point.
#[test]
fn every_code_point_to_charset() {
    let all = all_charsets();
    run_parallel(&all, |cs| {
        let mut p = make_pair("UTF-8", cs, Dir::To, false).unwrap();
        for cp in (1u32..0xD800).chain(0xE000..0x110000) {
            p.check(&utf8_of(cp));
        }
        // Surrogates and out-of-range, as invalid UTF-8.
        for cp in (0xD800u32..0xE000).step_by(7) {
            p.check(&utf8_of(cp));
        }
    });
}

/// Every code point, charset's decode direction through UTF-8 is covered by the
/// byte tests; here also check the encode direction with UTF-16 locale-free
/// pairs: charset -> UTF-16LE/BE.
#[test]
fn bytes_to_utf16() {
    let mut all: Vec<&str> = SBCS.to_vec();
    all.extend(MBCS);
    run_parallel(&all, |cs| {
        for target in ["UTF-16LE", "UTF-16BE"] {
            let mut p = make_pair(target, cs, Dir::From, false).unwrap();
            for b in 1..=255u8 {
                p.check(&[b]);
            }
        }
    });
}

/// Every 2-byte combination for the multibyte charsets (alone and followed by
/// an ASCII byte).
#[test]
fn every_two_byte_sequence() {
    run_parallel(MBCS, |cs| {
        let mut p = make_pair("UTF-8", cs, Dir::From, false).unwrap();
        for b1 in 0x80..=255u8 {
            for b2 in 1..=255u8 {
                p.check(&[b1, b2]);
            }
            // Same lead followed by a long run, to exercise resynchronisation.
            let run: Vec<u8> = (1..=255u8)
                .map(|x| if x < 0x80 { x } else { 0x41 })
                .collect();
            let mut s = vec![b1];
            s.extend(&run);
            p.check(&s);
        }
    });
}

/// EUC-JP 0x8F three-byte sequences and GB18030 four-byte sequences.
#[test]
fn three_and_four_byte_sequences() {
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut p = make_pair("UTF-8", "EUC-JP", Dir::From, false).unwrap();
            for b2 in 1..=255u8 {
                for b3 in 1..=255u8 {
                    p.check(&[0x8F, b2, b3]);
                }
            }
        });
        s.spawn(|| {
            let mut p = make_pair("UTF-8", "GB18030", Dir::From, false).unwrap();
            // Batch a whole (b1,b2,b3) column of b4 values per string.
            for b1 in 0x81..=0xFEu8 {
                for b2 in 0x2F..=0x3Au8 {
                    for b3 in 0x80..=0xFFu8 {
                        let mut s = Vec::new();
                        for b4 in 0x2F..=0x3Au8 {
                            s.extend([b1, b2, b3, b4]);
                        }
                        p.check(&s);
                        for b4 in 0x2F..=0x3Au8 {
                            p.check(&[b1, b2, b3, b4]);
                        }
                    }
                }
            }
        });
    });
}
