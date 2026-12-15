#![cfg(have_c_oracle)]
//! Differential tests of PPMd7 (7z and RAR variants) and PPMd8 (zip method 98)
//! against archive_ppmd7.c / archive_ppmd8.c: encoder output byte-for-byte,
//! decoder symbol-for-symbol (including garbage streams and the real archives
//! shipped with libarchive's tests).

mod common;
use archive_util_difftest::ppmd7::{Ppmd7, Ppmd7RangeDec, Ppmd7zRangeEnc};
use archive_util_difftest::ppmd8::Ppmd8;
use archive_util_difftest::ppmd_util::SliceIn;
use common::{ppmd_lock, test_file, uudecode, Rng};

extern "C" {
    fn shim_ppmd7_encode(
        inp: *const u8,
        n: usize,
        mem: u32,
        order: u32,
        end_mark: i32,
        out: *mut u8,
        outcap: usize,
        outlen: *mut usize,
    ) -> i32;
    fn shim_ppmd7_decode(
        rar: i32,
        inp: *const u8,
        inlen: usize,
        mem: u32,
        order: u32,
        out: *mut i32,
        maxsyms: usize,
        nsyms: *mut usize,
        init_ok: *mut i32,
        finished_ok: *mut i32,
    ) -> i32;
    fn shim_ppmd8_decode(
        inp: *const u8,
        inlen: usize,
        mem: u32,
        order: u32,
        restore: u32,
        out: *mut i32,
        maxsyms: usize,
        nsyms: *mut usize,
        init_ok: *mut i32,
        finished_ok: *mut i32,
    ) -> i32;
}

#[derive(Debug, PartialEq, Eq, Clone)]
struct Dec {
    syms: Vec<i32>,
    init_ok: bool,
    finished_ok: bool,
}

/// `None` when the C crashed or hung (undefined behaviour on corrupt input).
fn c7_decode(rar: bool, inp: &[u8], mem: u32, order: u32, maxsyms: usize) -> Option<Dec> {
    let mut out = vec![0i32; maxsyms];
    let (mut n, mut iok, mut fok) = (0usize, 0i32, 0i32);
    // SAFETY: valid buffers; out has maxsyms entries.
    let rc = unsafe {
        shim_ppmd7_decode(
            i32::from(rar),
            inp.as_ptr(),
            inp.len(),
            mem,
            order,
            out.as_mut_ptr(),
            maxsyms,
            &mut n,
            &mut iok,
            &mut fok,
        )
    };
    if rc != 0 {
        return None;
    }
    out.truncate(n);
    Some(Dec {
        syms: out,
        init_ok: iok != 0,
        finished_ok: fok != 0,
    })
}

fn r7_decode(rar: bool, inp: &[u8], mem: u32, order: u32, maxsyms: usize) -> Dec {
    let mut p = Ppmd7::new();
    assert!(p.alloc(mem));
    p.init(order);
    let s = SliceIn::new(inp);
    let mut rc = if rar {
        Ppmd7RangeDec::new_rar(s)
    } else {
        Ppmd7RangeDec::new_7z(s)
    };
    let init_ok = rc.init();
    let mut syms = Vec::new();
    if init_ok {
        while syms.len() < maxsyms {
            let s = p.decode_symbol(&mut rc);
            syms.push(s);
            if s < 0 {
                break;
            }
        }
    }
    Dec {
        syms,
        init_ok,
        finished_ok: rc.is_finished_ok(),
    }
}

fn c7_encode(data: &[u8], mem: u32, order: u32, end_mark: bool) -> Vec<u8> {
    let cap = data.len() * 2 + 4096;
    let mut out = vec![0u8; cap];
    let mut n = 0usize;
    // SAFETY: valid buffers; the shim never writes past `cap`.
    let rc = unsafe {
        shim_ppmd7_encode(
            data.as_ptr(),
            data.len(),
            mem,
            order,
            i32::from(end_mark),
            out.as_mut_ptr(),
            cap,
            &mut n,
        )
    };
    assert_eq!(rc, 0, "C alloc failed");
    assert!(n <= cap);
    out.truncate(n);
    out
}

fn r7_encode(data: &[u8], mem: u32, order: u32, end_mark: bool) -> Vec<u8> {
    let mut p = Ppmd7::new();
    assert!(p.alloc(mem));
    p.init(order);
    let mut rc = Ppmd7zRangeEnc::new(Vec::new());
    for &b in data {
        p.encode_symbol(&mut rc, i32::from(b));
    }
    if end_mark {
        p.encode_symbol(&mut rc, -1);
    }
    rc.flush_data();
    rc.stream
}

fn c8_decode(inp: &[u8], mem: u32, order: u32, restore: u32, maxsyms: usize) -> Option<Dec> {
    let mut out = vec![0i32; maxsyms];
    let (mut n, mut iok, mut fok) = (0usize, 0i32, 0i32);
    // SAFETY: valid buffers; out has maxsyms entries.
    let rc = unsafe {
        shim_ppmd8_decode(
            inp.as_ptr(),
            inp.len(),
            mem,
            order,
            restore,
            out.as_mut_ptr(),
            maxsyms,
            &mut n,
            &mut iok,
            &mut fok,
        )
    };
    if rc != 0 {
        return None;
    }
    out.truncate(n);
    Some(Dec {
        syms: out,
        init_ok: iok != 0,
        finished_ok: fok != 0,
    })
}

fn r8_decode(inp: &[u8], mem: u32, order: u32, restore: u32, maxsyms: usize) -> Dec {
    let mut p = Ppmd8::new();
    assert!(p.alloc(mem));
    p.init(order, restore);
    let mut s = SliceIn::new(inp);
    let init_ok = p.range_dec_init(&mut s);
    let mut syms = Vec::new();
    if init_ok {
        while syms.len() < maxsyms {
            let x = p.decode_symbol(&mut s);
            syms.push(x);
            if x < 0 {
                break;
            }
        }
    }
    Dec {
        syms,
        init_ok,
        finished_ok: p.is_finished_ok(),
    }
}

const WORDS: &[&str] = &[
    "the",
    "of",
    "and",
    "to",
    "in",
    "is",
    "that",
    "it",
    "was",
    "for",
    "on",
    "are",
    "with",
    "as",
    "his",
    "they",
    "be",
    "at",
    "one",
    "have",
    "this",
    "from",
    "or",
    "had",
    "by",
    "hot",
    "word",
    "but",
    "what",
    "some",
    "we",
    "can",
    "out",
    "other",
    "were",
    "all",
    "there",
    "when",
    "up",
    "use",
    "your",
    "how",
    "said",
    "an",
    "each",
    "she",
    "archive",
    "libarchive",
    "entry",
    "stream",
    "\n",
    "\r\n",
    "\t",
];

fn gen_data(r: &mut Rng) -> Vec<u8> {
    let len = match r.below(20) {
        0 => 0,
        1 => 1 + r.below(8) as usize,
        2..=15 => r.below(12_000) as usize,
        16..=18 => r.below(60_000) as usize,
        _ => r.below(250_000) as usize,
    };
    let mut d = Vec::with_capacity(len);
    let kind = r.below(7);
    let alpha = 2 + r.below(12) as u8;
    let mut block = Vec::new();
    for _ in 0..(1 + r.below(300)) {
        block.push(r.next() as u8);
    }
    while d.len() < len {
        match kind {
            0 => d.push(r.next() as u8),
            1 => d.push(b'a' + r.below(u64::from(alpha)) as u8),
            2 | 3 => {
                d.extend_from_slice(r.pick(WORDS).as_bytes());
                d.push(if r.chance(1, 10) { b'\n' } else { b' ' });
            }
            4 => {
                let off = r.below(block.len() as u64) as usize;
                d.extend_from_slice(&block[off..]);
                if r.chance(1, 5) {
                    d.push(r.next() as u8);
                }
            }
            5 => {
                let b = r.next() as u8;
                let n = 1 + r.below(2000);
                d.extend(std::iter::repeat_n(b, n as usize));
            }
            _ => match r.below(3) {
                0 => d.push(r.next() as u8),
                1 => d.extend_from_slice(r.pick(WORDS).as_bytes()),
                _ => d.extend_from_slice(&block),
            },
        }
    }
    d.truncate(len);
    d
}

fn gen_mem(r: &mut Rng) -> u32 {
    let k = 11 + r.below(12) as u32; // 2 KiB .. 4 MiB
    (1u32 << k) + r.below(1u64 << k) as u32
}

fn gen_stream(r: &mut Rng) -> Vec<u8> {
    let len = match r.below(4) {
        0 => r.below(64) as usize,
        1 | 2 => r.below(20_000) as usize,
        _ => r.below(120_000) as usize,
    };
    let kind = r.below(5);
    let mut v: Vec<u8> = (0..len)
        .map(|_| match kind {
            0 | 1 => r.next() as u8,
            2 => 0,
            3 => {
                if r.chance(1, 30) {
                    r.next() as u8
                } else {
                    0
                }
            }
            _ => {
                if r.chance(1, 30) {
                    r.next() as u8
                } else {
                    0xff
                }
            }
        })
        .collect();
    // 7z streams start with a zero byte; make the garbage mostly pass init.
    if !v.is_empty() && r.chance(3, 4) {
        v[0] = 0;
    }
    v
}

#[test]
fn ppmd7_encode_decode_match_c_500_params() {
    let _g = ppmd_lock();
    let mut r = Rng::new(0x7a77);
    let mut total_in = 0usize;
    for i in 0..500 {
        let data = gen_data(&mut r);
        let mem = gen_mem(&mut r);
        let order = 2 + r.below(63) as u32;
        let end_mark = r.chance(1, 2);
        let ctx = format!(
            "case {i}: len={} mem={mem} order={order} end_mark={end_mark}",
            data.len()
        );
        let ce = c7_encode(&data, mem, order, end_mark);
        let re = r7_encode(&data, mem, order, end_mark);
        assert!(
            ce == re,
            "encoder output differs ({} vs {} bytes) {ctx}",
            ce.len(),
            re.len()
        );
        total_in += data.len();
        let mut expect: Vec<i32> = data.iter().map(|&b| i32::from(b)).collect();
        if end_mark {
            expect.push(-1);
        }
        let max = expect.len() + 16;
        let cd = c7_decode(false, &ce, mem, order, max)
            .unwrap_or_else(|| panic!("C decode crashed {ctx}"));
        let rd = r7_decode(false, &ce, mem, order, max);
        assert_eq!(cd, rd, "7z decode differs {ctx}");
        assert!(rd.init_ok);
        if end_mark {
            assert_eq!(rd.syms, expect, "round trip {ctx}");
        } else {
            assert_eq!(&rd.syms[..data.len()], &expect[..], "round trip {ctx}");
        }
    }
    eprintln!("ppmd7: 500 parameter sets, {total_in} input bytes encoded+decoded identically");
}

#[test]
fn ppmd7_garbage_streams_match_c() {
    let _g = ppmd_lock();
    let mut r = Rng::new(0x6a7b);
    let (mut compared, mut c_crash, mut syms_total) = (0, 0, 0usize);
    for i in 0..500 {
        let s = gen_stream(&mut r);
        let mem = gen_mem(&mut r);
        let order = 2 + r.below(63) as u32;
        let rar = r.chance(1, 2);
        let max = 200_000;
        let rd = r7_decode(rar, &s, mem, order, max);
        match c7_decode(rar, &s, mem, order, max) {
            Some(cd) => {
                assert_eq!(
                    cd,
                    rd,
                    "garbage decode differs: case {i} rar={rar} len={} mem={mem} order={order}",
                    s.len()
                );
                compared += 1;
                syms_total += cd.syms.len();
            }
            None => c_crash += 1,
        }
    }
    eprintln!("ppmd7 garbage: {compared} compared ({syms_total} symbols), {c_crash} skipped (C crashed/hung)");
    assert!(compared >= 400, "too few comparable cases");
}

#[test]
fn ppmd8_garbage_streams_match_c_500_params() {
    let _g = ppmd_lock();
    let mut r = Rng::new(0x8a88);
    let (mut compared, mut c_crash, mut syms_total) = (0, 0, 0usize);
    for i in 0..500 {
        let s = gen_stream(&mut r);
        let mem = gen_mem(&mut r);
        let order = 2 + r.below(15) as u32;
        let restore = r.below(2) as u32;
        let max = 300_000;
        let rd = r8_decode(&s, mem, order, restore, max);
        match c8_decode(&s, mem, order, restore, max) {
            Some(cd) => {
                assert_eq!(cd, rd, "ppmd8 garbage decode differs: case {i} len={} mem={mem} order={order} restore={restore}", s.len());
                compared += 1;
                syms_total += cd.syms.len();
            }
            None => c_crash += 1,
        }
    }
    eprintln!("ppmd8 garbage: {compared} compared ({syms_total} symbols), {c_crash} skipped (C crashed/hung)");
    assert!(compared >= 400, "too few comparable cases");
}

fn read_uu(name: &str) -> Vec<u8> {
    let p = test_file(name);
    uudecode(&std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
}

/// Decode `stream` in both and require identical, and (when `expect_many`)
/// plentiful, output.  Returns the number of symbols.
fn same7(rar: bool, stream: &[u8], mem: u32, order: u32, what: &str) -> usize {
    let max = 4_000_000;
    let rd = r7_decode(rar, stream, mem, order, max);
    let cd =
        c7_decode(rar, stream, mem, order, max).unwrap_or_else(|| panic!("C crashed on {what}"));
    assert_eq!(cd, rd, "{what}");
    rd.syms.len()
}

#[test]
fn ppmd7_real_7z_archive_matches_c() {
    let _g = ppmd_lock();
    let d = read_uu("test_read_format_7zip_ppmd.7z.uu");
    let nho = u64::from_le_bytes(d[12..20].try_into().unwrap()) as usize;
    // Packed stream = everything between the 32-byte start header and the
    // (unencoded) header; coder properties: 23 03 04 01 05 <order> <mem LE32>.
    let stream = &d[32..32 + nho];
    let pos = d
        .windows(5)
        .position(|w| w == [0x23, 0x03, 0x04, 0x01, 0x05])
        .expect("PPMd coder not found");
    let order = u32::from(d[pos + 5]);
    let mem = u32::from_le_bytes(d[pos + 6..pos + 10].try_into().unwrap());
    let n = same7(false, stream, mem, order, "7z ppmd archive");
    let rd = r7_decode(false, stream, mem, order, 4_000_000);
    let plain: Vec<u8> = rd
        .syms
        .iter()
        .take_while(|&&s| s >= 0)
        .map(|&s| s as u8)
        .collect();
    eprintln!(
        "7z ppmd: order={order} mem={mem}, {n} symbols, first bytes {:?}",
        String::from_utf8_lossy(&plain[..plain.len().min(24)])
    );
    assert!(
        n > 1000 && plain.len() > 1000,
        "stream did not decode to real data"
    );
}

#[test]
fn ppmd7_real_rar_archives_match_c() {
    let _g = ppmd_lock();
    let mut decoded = 0;
    for name in [
        "test_read_format_rar_ppmd_lzss_conversion.rar.uu",
        "test_read_format_rar_ppmd_use_after_free.rar.uu",
        "test_read_format_rar_ppmd_use_after_free2.rar.uu",
    ] {
        let d = read_uu(name);
        // Walk RAR 1.5-4.x blocks: marker(7), then CRC16 type flags(2) size(2) [add_size(4)].
        let mut pos = 7usize;
        while pos + 7 <= d.len() {
            let ty = d[pos + 2];
            let flags = u16::from_le_bytes([d[pos + 3], d[pos + 4]]);
            let hsize = usize::from(u16::from_le_bytes([d[pos + 5], d[pos + 6]]));
            if hsize < 7 {
                break;
            }
            let add = if flags & 0x8000 != 0 && pos + 11 <= d.len() {
                u32::from_le_bytes(d[pos + 7..pos + 11].try_into().unwrap()) as usize
            } else {
                0
            };
            if ty == 0x74 && pos + 26 <= d.len() {
                let method = d[pos + 25];
                let data = d
                    .get(pos + hsize..(pos + hsize + add).min(d.len()))
                    .unwrap_or(&[]);
                if (0x31..=0x35).contains(&method) && data.len() > 4 && data[0] & 0x80 != 0 {
                    let pf = data[0] & 0x7f;
                    let mut o = 1;
                    let (mut mem, mut order) = (0u32, 0u32);
                    if pf & 0x20 != 0 {
                        mem = (u32::from(data[o]) + 1) << 20;
                        o += 1;
                        let mut mo = u32::from(pf & 0x1f) + 1;
                        if mo > 16 {
                            mo = 16 + (mo - 16) * 3;
                        }
                        order = mo;
                    }
                    if pf & 0x40 != 0 {
                        o += 1;
                    }
                    if order >= 2 && mem > 0 && mem <= 64 << 20 {
                        let n = same7(true, &data[o..], mem, order, &format!("{name} @ {pos}"));
                        eprintln!("{name}: block at {pos}: order={order} mem={mem}: {n} symbols identical");
                        decoded += 1;
                    }
                }
            }
            pos += hsize + add;
        }
    }
    assert!(
        decoded >= 1,
        "expected PPMd members in the rar fixtures, found {decoded}"
    );

    // The use-after-free fixtures are deliberately malformed: try every
    // offset that looks like a PPMd block start and require identical output.
    let (mut tried, mut c_crash) = (0, 0);
    for name in [
        "test_read_format_rar_ppmd_use_after_free.rar.uu",
        "test_read_format_rar_ppmd_use_after_free2.rar.uu",
    ] {
        let d = read_uu(name);
        for o in 0..d.len().saturating_sub(8) {
            let pf = d[o] & 0x7f;
            if d[o] & 0x80 == 0 || pf & 0x20 == 0 {
                continue;
            }
            let mem = (u32::from(d[o + 1]) + 1) << 20;
            let mut order = u32::from(pf & 0x1f) + 1;
            if order > 16 {
                order = 16 + (order - 16) * 3;
            }
            if order < 2 || mem > 8 << 20 {
                continue;
            }
            let skip = if pf & 0x40 != 0 { 3 } else { 2 };
            let st = &d[o + skip..];
            let rd = r7_decode(true, st, mem, order, 100_000);
            match c7_decode(true, st, mem, order, 100_000) {
                Some(cd) => {
                    assert_eq!(cd, rd, "{name} offset {o}");
                    tried += 1;
                }
                None => c_crash += 1,
            }
        }
    }
    eprintln!(
        "rar ppmd malformed fixtures: {tried} offsets compared, {c_crash} skipped (C crashed)"
    );
    assert!(tried >= 4, "too few offsets compared: {tried}");
}

#[test]
fn ppmd8_real_zipx_archives_match_c() {
    let _g = ppmd_lock();
    let mut decoded = 0;
    for name in [
        "test_read_format_zip_ppmd8.zipx.uu",
        "test_read_format_zip_ppmd8_multi.zipx.uu",
        "test_read_format_zip_ppmd8_crash_1.zipx.uu",
        "test_read_format_zip_ppmd8_crash_2.zipx.uu",
    ] {
        let d = read_uu(name);
        let mut pos = 0usize;
        while pos + 30 <= d.len() && d[pos..pos + 4] == *b"PK\x03\x04" {
            let method = u16::from_le_bytes([d[pos + 8], d[pos + 9]]);
            let csize = u32::from_le_bytes(d[pos + 18..pos + 22].try_into().unwrap()) as usize;
            let nlen = usize::from(u16::from_le_bytes([d[pos + 26], d[pos + 27]]));
            let xlen = usize::from(u16::from_le_bytes([d[pos + 28], d[pos + 29]]));
            let start = pos + 30 + nlen + xlen;
            let end = (start + csize).min(d.len());
            if method == 98 && end >= start + 2 {
                let props = u16::from_le_bytes([d[start], d[start + 1]]);
                let order = u32::from(props & 0xf) + 1;
                let mem = (u32::from((props >> 4) & 0xff) + 1) << 20;
                let restore = u32::from(props >> 12);
                let stream = &d[start + 2..end];
                let max = 4_000_000;
                let rd = r8_decode(stream, mem, order, restore, max);
                match c8_decode(stream, mem, order, restore, max) {
                    Some(cd) => {
                        assert_eq!(cd, rd, "{name} @ {pos}");
                        eprintln!("{name} @ {pos}: order={order} mem={mem} restore={restore}: {} symbols identical", rd.syms.len());
                        decoded += 1;
                    }
                    None => eprintln!("{name} @ {pos}: C crashed (corrupt fixture), Rust produced {} symbols without panic", rd.syms.len()),
                }
            }
            pos = end;
        }
    }
    assert!(
        decoded >= 2,
        "expected PPMd8 members in the zipx fixtures, found {decoded}"
    );
}
