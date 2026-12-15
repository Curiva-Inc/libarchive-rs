//! Streaming block compression (LZ4_compress_fast_continue / LZ4_compress_HC_continue with
//! dictionaries, saveDict, resets) differential tests.
mod common;
use common::*;
use lz4_oracle as o;
use rs_lz4::{block, hc};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

static OK_BLOCKS: AtomicUsize = AtomicUsize::new(0);
static FAILED_BLOCKS: AtomicUsize = AtomicUsize::new(0);
static SAVED: AtomicUsize = AtomicUsize::new(0);
static DEST_SIZE_PARTIAL: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    /// each block directly follows the previous data in memory
    Prefix,
    /// every block lives in its own allocation (external dictionary)
    Ext,
}

struct Blocks {
    mode: Mode,
    /// Prefix: dict ++ data
    big: Vec<u8>,
    dict_len: usize,
    /// Ext: separately allocated blocks, 16 bytes of lead padding each
    sep: Vec<Vec<u8>>,
    pos: usize,
}

impl Blocks {
    fn new(mode: Mode, dict: &[u8], data: &[u8]) -> Blocks {
        let mut big = vec![];
        if mode == Mode::Prefix {
            big.extend_from_slice(dict);
            big.extend_from_slice(data);
        }
        Blocks {
            mode,
            big,
            dict_len: dict.len(),
            sep: vec![],
            pos: 0,
        }
    }
    /// `(pointer, len)` of the next block; the memory stays alive as long as `self`.
    fn next(&mut self, data: &[u8], n: usize) -> (*const u8, usize) {
        let n = n.min(data.len() - self.pos);
        let r = match self.mode {
            Mode::Prefix => (
                unsafe { self.big.as_ptr().add(self.dict_len + self.pos) },
                n,
            ),
            Mode::Ext => {
                let mut v = vec![0xA5u8; 16 + n + 16];
                v[16..16 + n].copy_from_slice(&data[self.pos..self.pos + n]);
                self.sep.push(v);
                (unsafe { self.sep.last().unwrap().as_ptr().add(16) }, n)
            }
        };
        self.pos += n;
        r
    }
}

fn sizes(r: &mut Rng, total: usize) -> Vec<usize> {
    let mut v = vec![];
    let mut s = 0;
    while s < total {
        let n = match r.below(8) {
            0 => 0,
            1 => 1 + r.below(12) as usize,
            2 => 12 + r.below(8) as usize,
            3 => 100 + r.below(1000) as usize,
            4 => 65536 - 2 + r.below(5) as usize,
            5 => 1 + r.below(30_000) as usize,
            6 => 1 + r.below(150_000) as usize,
            _ => 1 + r.below(3000) as usize,
        };
        v.push(n);
        s += n;
    }
    v
}

fn run_fast(label: &str, dict: &[u8], data: &[u8], mode: Mode, r: &mut Rng) {
    let mut blocks = Blocks::new(mode, dict, data);
    let mut cs = o::Stream::new();
    let mut rs = block::Stream::new();
    let dict_ptr: Vec<u8>; // C keeps pointers into the dictionary
    let (cd, rd);
    if dict.is_empty() && r.below(2) == 0 {
        // no loadDict at all
        cd = 0;
        rd = 0;
    } else if mode == Mode::Prefix {
        cd = unsafe { cs.load_dict(&blocks.big[..dict.len()]) };
        rd = rs.load_dict(&blocks.big[..dict.len()]);
    } else {
        dict_ptr = dict.to_vec();
        cd = unsafe { cs.load_dict(&dict_ptr) };
        rd = rs.load_dict(&dict_ptr);
        std::mem::forget(dict_ptr); // keep the address valid for the whole run
    }
    assert_eq!(cd, rd, "{label}: load_dict");
    let mut safe_c = vec![0u8; 70_000];
    let mut safe_r = vec![0u8; 70_000];
    let mut contiguous = true;
    let plan = sizes(r, data.len());
    for (bi, &n) in plan.iter().enumerate() {
        if blocks.pos >= data.len() {
            break;
        }
        let (ptr, n) = blocks.next(data, n);
        let src = unsafe { std::slice::from_raw_parts(ptr, n) };
        let bound = rs_lz4::compress_bound(n as i32) as usize;
        let cap = match r.below(6) {
            0 => r.below(bound as u64 + 1) as usize,
            1 => bound.saturating_sub(1 + r.below(8) as usize),
            _ => bound,
        };
        let accel = [1, 1, 2, 3, 8, 100, 65537, 0, -5][r.below(9) as usize];
        let mut cb = vec![0u8; cap];
        let mut rb = vec![0u8; cap];
        let ccon = mode == Mode::Prefix && contiguous;
        let a = unsafe { cs.compress_fast_continue(ptr, n as i32, &mut cb, accel) };
        let b = rs.compress_fast_continue(src, &mut rb, accel, ccon);
        assert_eq!(
            a, b,
            "{label} {mode:?}: block {bi} n={n} cap={cap} accel={accel}: ret"
        );
        if a > 0 {
            OK_BLOCKS.fetch_add(1, Relaxed);
            assert_eq!(
                cb[..a as usize],
                rb[..b as usize],
                "{label} {mode:?}: block {bi} n={n} cap={cap} accel={accel}: bytes"
            );
        } else if n > 0 {
            FAILED_BLOCKS.fetch_add(1, Relaxed);
        }
        contiguous = true;
        match r.below(14) {
            0 | 1 => {
                let sz = [0i32, 1, 3, 4, 100, 5000, 65536, 70000, -1][r.below(9) as usize];
                let a = unsafe { cs.save_dict(safe_c.as_mut_ptr(), sz) };
                let b = rs.save_dict(&mut safe_r, sz);
                assert_eq!(a, b, "{label}: save_dict({sz}) ret");
                if a > 0 {
                    SAVED.fetch_add(1, Relaxed);
                }
                assert_eq!(
                    safe_c[..a.max(0) as usize],
                    safe_r[..b.max(0) as usize],
                    "{label}: save_dict bytes"
                );
                contiguous = false;
            }
            2 => {
                cs.reset_fast();
                rs.reset_fast();
            }
            3 if r.below(4) == 0 => {
                cs.reset();
                rs.reset();
            }
            _ => {}
        }
    }
}

#[test]
fn fast_continue_prefix_and_ext() {
    let dicts: Vec<Vec<u8>> = vec![
        vec![],
        vec![1, 2, 3],
        text(100, 1),
        text(70_000, 2),
        mixed(20_000, 3),
    ];
    let datas = [
        text(60_000, 4),
        mixed(400_000, 5),
        random(30_000, 6),
        runs(100_000, 7),
    ];
    let mut r = Rng::new(31);
    for (di, d) in dicts.iter().enumerate() {
        for (si, data) in datas.iter().enumerate() {
            for mode in [Mode::Prefix, Mode::Ext] {
                for rep in 0..6 {
                    run_fast(&format!("d{di} s{si} rep{rep}"), d, data, mode, &mut r);
                }
            }
        }
    }
}

#[test]
fn fast_continue_many_small() {
    let mut r = Rng::new(32);
    for k in 0..300 {
        let data = mixed(2000 + r.below(20_000) as usize, 100 + k);
        let dict = if r.below(2) == 0 {
            vec![]
        } else {
            text(r.below(5000) as usize, k)
        };
        for mode in [Mode::Prefix, Mode::Ext] {
            run_fast(&format!("small{k}"), &dict, &data, mode, &mut r);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// HC streaming
// ---------------------------------------------------------------------------------------------

fn run_hc(label: &str, dict: &[u8], data: &[u8], mode: Mode, level: i32, r: &mut Rng) {
    let mut blocks = Blocks::new(mode, dict, data);
    let mut cs = o::StreamHc::new();
    let mut rs = hc::StreamHc::new();
    cs.reset(level);
    rs.reset(level);
    let dict_keep: Vec<u8>;
    if !(dict.is_empty() && r.below(2) == 0) {
        let (cd, rd);
        if mode == Mode::Prefix {
            cd = unsafe { cs.load_dict(blocks.big.as_ptr(), dict.len() as i32) };
            rd = rs.load_dict(&blocks.big[..dict.len()]);
        } else {
            dict_keep = dict.to_vec();
            cd = unsafe {
                cs.load_dict(
                    if dict_keep.is_empty() {
                        std::ptr::NonNull::dangling().as_ptr()
                    } else {
                        dict_keep.as_ptr()
                    },
                    dict_keep.len() as i32,
                )
            };
            rd = rs.load_dict(&dict_keep);
            std::mem::forget(dict_keep);
        }
        assert_eq!(cd, rd, "{label}: load_dict");
    }
    let mut safe_c = vec![0u8; 70_000];
    let mut safe_r = vec![0u8; 70_000];
    let mut contiguous = true;
    let plan = sizes(r, data.len());
    for (bi, &n) in plan.iter().enumerate() {
        if blocks.pos >= data.len() {
            break;
        }
        let (ptr, n) = blocks.next(data, n);
        let src = unsafe { std::slice::from_raw_parts(ptr, n) };
        let bound = rs_lz4::compress_bound(n as i32) as usize;
        let ccon = mode == Mode::Prefix && contiguous;
        let kind = r.below(4);
        if kind == 0 {
            // destSize variant
            let target = 1 + r.below(bound as u64 + 20) as usize;
            let mut cb = vec![0u8; target];
            let mut rb = vec![0u8; target];
            let mut sc = n as i32;
            let mut sr = n as i32;
            let a = unsafe { cs.compress_continue_dest_size(ptr, &mut sc, &mut cb) };
            let b = rs.compress_continue_dest_size(src, &mut rb, &mut sr, ccon);
            assert_eq!(
                (a, sc),
                (b, sr),
                "{label} {mode:?} L{level}: block {bi} destSize n={n} target={target}"
            );
            if a > 0 {
                if (sc as usize) < n {
                    DEST_SIZE_PARTIAL.fetch_add(1, Relaxed);
                }
                assert_eq!(
                    cb[..a as usize],
                    rb[..b as usize],
                    "{label} {mode:?} L{level}: block {bi} destSize bytes"
                );
            }
        } else {
            let cap = match r.below(5) {
                0 => r.below(bound as u64 + 1) as usize,
                1 => bound.saturating_sub(1 + r.below(8) as usize),
                _ => bound,
            };
            let mut cb = vec![0u8; cap];
            let mut rb = vec![0u8; cap];
            let a = unsafe { cs.compress_continue(ptr, n as i32, &mut cb) };
            let b = rs.compress_continue(src, &mut rb, ccon);
            assert_eq!(
                a, b,
                "{label} {mode:?} L{level}: block {bi} n={n} cap={cap}: ret"
            );
            if a > 0 {
                assert_eq!(
                    cb[..a as usize],
                    rb[..b as usize],
                    "{label} {mode:?} L{level}: block {bi} n={n} cap={cap}: bytes"
                );
            }
        }
        contiguous = true;
        match r.below(14) {
            0 | 1 => {
                let sz = [0i32, 1, 3, 4, 100, 5000, 65536, 70000, -1][r.below(9) as usize];
                let a = unsafe { cs.save_dict(safe_c.as_mut_ptr(), sz) };
                let b = rs.save_dict(&mut safe_r, sz);
                assert_eq!(a, b, "{label}: save_dict({sz}) ret");
                if a > 0 {
                    SAVED.fetch_add(1, Relaxed);
                }
                assert_eq!(
                    safe_c[..a.max(0) as usize],
                    safe_r[..b.max(0) as usize],
                    "{label}: save_dict bytes"
                );
                contiguous = false;
            }
            2 => {
                let nl = [2, 3, 9, 10, 12][r.below(5) as usize];
                cs.reset_fast(nl);
                rs.reset_fast(nl);
            }
            _ => {}
        }
    }
}

#[test]
fn hc_continue_prefix_and_ext() {
    let dicts: Vec<Vec<u8>> = vec![vec![], vec![9, 8, 7], text(100, 1), text(70_000, 2)];
    let datas = [text(50_000, 4), mixed(150_000, 5), random(20_000, 6)];
    let mut r = Rng::new(33);
    for (di, d) in dicts.iter().enumerate() {
        for (si, data) in datas.iter().enumerate() {
            for mode in [Mode::Prefix, Mode::Ext] {
                for level in [2, 3, 4, 5, 6, 8, 9, 10, 11, 12] {
                    run_hc(&format!("d{di} s{si}"), d, data, mode, level, &mut r);
                }
            }
        }
    }
}

#[test]
fn coverage_counters() {
    // runs after the others only by name order within one binary when --test-threads=1; otherwise
    // it just re-runs a slice and checks the counters from its own work.
    let mut r = Rng::new(35);
    let data = mixed(300_000, 9);
    run_fast("cov", &text(5000, 1), &data, Mode::Prefix, &mut r);
    run_fast("cov", &text(5000, 1), &data, Mode::Ext, &mut r);
    run_hc("cov", &text(5000, 1), &data, Mode::Prefix, 9, &mut r);
    run_hc("cov", &text(5000, 1), &data, Mode::Ext, 12, &mut r);
    assert!(
        OK_BLOCKS.load(Relaxed) > 20,
        "ok blocks {}",
        OK_BLOCKS.load(Relaxed)
    );
    assert!(
        FAILED_BLOCKS.load(Relaxed) > 0,
        "limited-output failures were never exercised"
    );
    assert!(SAVED.load(Relaxed) > 0, "save_dict never exercised");
}

#[test]
fn hc_continue_many_small() {
    let mut r = Rng::new(34);
    for k in 0..120 {
        let data = mixed(2000 + r.below(20_000) as usize, 500 + k);
        let dict = if r.below(2) == 0 {
            vec![]
        } else {
            text(r.below(5000) as usize, k)
        };
        let level = [2, 3, 6, 9, 10, 12][r.below(6) as usize];
        for mode in [Mode::Prefix, Mode::Ext] {
            run_hc(&format!("small{k}"), &dict, &data, mode, level, &mut r);
        }
    }
}
