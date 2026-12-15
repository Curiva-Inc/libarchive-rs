mod common;
use common::*;
use rs_lz4::decode::Dict;

const FILL: u8 = 0xA5;

static OK_CASES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static ERR_CASES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn tally(ret: i32) {
    use std::sync::atomic::Ordering::Relaxed;
    if ret >= 0 {
        OK_CASES.fetch_add(1, Relaxed);
    } else {
        ERR_CASES.fetch_add(1, Relaxed);
    }
}

fn report(name: &str) {
    use std::sync::atomic::Ordering::Relaxed;
    eprintln!(
        "{name}: decoded ok = {}, error returns = {}",
        OK_CASES.load(Relaxed),
        ERR_CASES.load(Relaxed)
    );
}

fn comp(data: &[u8]) -> Vec<u8> {
    let mut c = vec![0u8; rs_lz4::compress_bound(data.len() as i32) as usize];
    let n = lz4_oracle::compress_default(data, &mut c);
    c.truncate(n as usize);
    c
}

fn comp_hc(data: &[u8], level: i32) -> Vec<u8> {
    let mut c = vec![0u8; rs_lz4::compress_bound(data.len() as i32) as usize];
    let n = lz4_oracle::compress_hc(data, &mut c, level);
    c.truncate(n as usize);
    c
}

/// compare oracle and port on one (src, capacity) pair, whole destination buffer included
fn cmp_plain(label: &str, src: &[u8], cap: usize, partial: Option<i32>) {
    let mut a = vec![FILL; cap];
    let mut b = vec![FILL; cap];
    let ra = lz4_oracle::decompress_safe_ex(src, &mut a, 0, lz4_oracle::DictKind::None, partial);
    let rb = match partial {
        None => rs_lz4::decode::decompress_safe(src, &mut b),
        Some(t) => rs_lz4::decode::decompress_safe_partial(src, &mut b, t),
    };
    assert_eq!(
        ra,
        rb,
        "{label}: ret (cap={cap}, partial={partial:?}, srclen={})",
        src.len()
    );
    tally(ra);
    assert_eq!(
        a, b,
        "{label}: output buffer (cap={cap}, partial={partial:?}, ret={ra})"
    );
}

#[test]
fn valid_streams_all_capacities() {
    for s in corpus().into_iter().filter(|s| s.data.len() <= 300_000) {
        let streams = vec![
            ("def", comp(&s.data)),
            ("hc3", comp_hc(&s.data, 3)),
            ("hc9", comp_hc(&s.data, 9)),
            ("hc12", comp_hc(&s.data, 12)),
        ];
        for (k, c) in streams {
            let n = s.data.len();
            for cap in [
                n,
                n + 1,
                n + 100,
                n.saturating_sub(1),
                n / 2,
                0,
                1,
                7,
                16,
                65,
                n + 4096,
            ] {
                cmp_plain(&format!("{}-{k}", s.name), &c, cap, None);
            }
            for t in [0, 1, 5, 17, 100, (n / 2) as i32, n as i32, n as i32 + 3, -1] {
                for cap in [n, n + 20, n / 2 + 1] {
                    cmp_plain(&format!("{}-{k}-partial", s.name), &c, cap, Some(t));
                }
            }
        }
    }
}

#[test]
fn truncated_streams() {
    for s in corpus().into_iter().filter(|s| s.data.len() <= 5000) {
        let c = comp(&s.data);
        for cut in 0..=c.len() {
            cmp_plain(
                &format!("{}-trunc{cut}", s.name),
                &c[..cut],
                s.data.len() + 8,
                None,
            );
            cmp_plain(
                &format!("{}-trunc{cut}", s.name),
                &c[..cut],
                s.data.len() / 2 + 1,
                None,
            );
            cmp_plain(
                &format!("{}-ptrunc{cut}", s.name),
                &c[..cut],
                s.data.len() + 8,
                Some((s.data.len() / 3) as i32),
            );
        }
    }
    // larger inputs: sampled cuts
    for s in corpus()
        .into_iter()
        .filter(|s| s.data.len() > 5000 && s.data.len() <= 300_000)
    {
        let c = comp(&s.data);
        let mut r = Rng::new(99);
        for _ in 0..400 {
            let cut = r.below(c.len() as u64 + 1) as usize;
            cmp_plain(
                &format!("{}-trunc{cut}", s.name),
                &c[..cut],
                s.data.len() + 8,
                None,
            );
        }
    }
}

fn mutate(c: &[u8], r: &mut Rng) -> Vec<u8> {
    let mut v = c.to_vec();
    match r.below(6) {
        0 | 1 => {
            for _ in 0..1 + r.below(3) {
                if v.is_empty() {
                    break;
                }
                let i = r.below(v.len() as u64) as usize;
                v[i] ^= 1 << r.below(8);
            }
        }
        2 => {
            for _ in 0..1 + r.below(4) {
                if v.is_empty() {
                    break;
                }
                let i = r.below(v.len() as u64) as usize;
                v[i] = r.next() as u8;
            }
        }
        3 => {
            if !v.is_empty() {
                let i = r.below(v.len() as u64) as usize;
                v.remove(i);
            }
        }
        4 => {
            let i = r.below(v.len() as u64 + 1) as usize;
            v.insert(i, r.next() as u8);
        }
        _ => {
            // make a long-length byte run (255s) somewhere
            if !v.is_empty() {
                let i = r.below(v.len() as u64) as usize;
                let n = 1 + r.below(6) as usize;
                for k in 0..n {
                    if i + k < v.len() {
                        v[i + k] = 255;
                    }
                }
            }
        }
    }
    v
}

#[test]
fn mutated_streams_2000_per_sample() {
    let mut count = 0usize;
    for s in corpus()
        .into_iter()
        .filter(|s| s.data.len() <= 70_000 && !s.data.is_empty())
    {
        let streams = [comp(&s.data), comp_hc(&s.data, 9)];
        let mut r = Rng::new(0xFEED ^ s.data.len() as u64);
        let caps = [
            s.data.len(),
            s.data.len() + 8,
            s.data.len() / 2 + 3,
            0usize,
            100,
        ];
        for i in 0..2000 {
            let c = &streams[i % 2];
            let m = mutate(c, &mut r);
            let cap = caps[r.below(caps.len() as u64) as usize];
            cmp_plain(&format!("{}-mut{i}", s.name), &m, cap, None);
            if i % 5 == 0 {
                cmp_plain(
                    &format!("{}-pmut{i}", s.name),
                    &m,
                    cap,
                    Some(r.below(cap as u64 + 5) as i32),
                );
            }
            count += 1;
        }
    }
    eprintln!("mutated cases: {count}");
    report("mutated");
    assert!(count >= 2000 * 20);
}

#[test]
fn garbage_inputs_tiny_buffers() {
    let mut r = Rng::new(0xBAD);
    let caps = [
        0usize, 1, 2, 3, 4, 5, 7, 8, 9, 11, 12, 13, 15, 16, 17, 18, 19, 31, 32, 33, 63, 64, 65, 66,
        100, 255, 256, 1000,
    ];
    let mut cases = 0;
    for len in 0..140usize {
        for _ in 0..60 {
            let mut g = vec![0u8; len];
            r.fill(&mut g);
            // bias toward plausible tokens occasionally
            if len > 0 && r.below(3) == 0 {
                g[0] = (r.below(16) << 4 | r.below(16)) as u8;
            }
            for &cap in &caps {
                cmp_plain("garbage", &g, cap, None);
                cmp_plain("garbage-partial", &g, cap, Some((cap / 2) as i32));
                cases += 2;
            }
        }
    }
    // larger garbage with big capacities (fast loop territory)
    for len in [200usize, 500, 2000, 10000] {
        for _ in 0..200 {
            let mut g = vec![0u8; len];
            r.fill(&mut g);
            for &cap in &[70usize, 300, 5000, 70000] {
                cmp_plain("garbage-big", &g, cap, None);
                cases += 1;
            }
        }
    }
    eprintln!("garbage cases: {cases}");
    report("garbage");
}

/// streams built from legal sequences with extreme lengths / offsets
#[test]
fn crafted_streams() {
    let mut r = Rng::new(7);
    for _ in 0..30000 {
        // random sequence soup: tokens with random lit/match lengths and offsets that may be 0/too large
        let mut v: Vec<u8> = vec![];
        let nseq = 1 + r.below(8);
        for _ in 0..nseq {
            let lit = r.below(300) as usize;
            let ml = r.below(300) as usize;
            let ltok = lit.min(15) as u8;
            let mtok = ml.min(15) as u8;
            v.push(ltok << 4 | mtok);
            if lit >= 15 {
                let mut x = lit - 15;
                while x >= 255 {
                    v.push(255);
                    x -= 255;
                }
                v.push(x as u8);
            }
            for _ in 0..lit {
                v.push(r.next() as u8);
            }
            let off = match r.below(5) {
                0 => 0,
                1 => 1 + r.below(8),
                2 => 1 + r.below(70),
                3 => 1 + r.below(70000),
                _ => 1 + r.below(300),
            } as u16;
            v.extend_from_slice(&off.to_le_bytes());
            if ml >= 15 {
                let mut x = ml - 15;
                while x >= 255 {
                    v.push(255);
                    x -= 255;
                }
                v.push(x as u8);
            }
        }
        // final literals
        let lit = r.below(40) as usize;
        v.push((lit.min(15) as u8) << 4);
        if lit >= 15 {
            v.push((lit - 15) as u8);
        }
        for _ in 0..lit {
            v.push(r.next() as u8);
        }
        for &cap in &[0usize, 20, 100, 700, 5000, 40000, 100000] {
            cmp_plain("crafted", &v, cap, None);
        }
        cmp_plain("crafted-partial", &v, 5000, Some(r.below(5000) as i32));
        cmp_plain("crafted-partial", &v, 300, Some(r.below(300) as i32));
    }
}

// ---------------------------------------------------------------------------------------------
// dictionary / prefix variants
// ---------------------------------------------------------------------------------------------

fn cmp_dict(
    label: &str,
    src: &[u8],
    buf: &[u8],
    dst_off: usize,
    kind: lz4_oracle::DictKind,
    dict: Dict,
    partial: Option<i32>,
) {
    let mut a = buf.to_vec();
    let mut b = buf.to_vec();
    let ra = lz4_oracle::decompress_safe_ex(src, &mut a, dst_off, kind, partial);
    let rb = match partial {
        None => rs_lz4::decode::decompress_safe_using_dict(src, &mut b, dst_off, dict),
        Some(t) => {
            rs_lz4::decode::decompress_safe_partial_using_dict(src, &mut b, dst_off, t, dict)
        }
    };
    assert_eq!(
        ra, rb,
        "{label}: ret kind={kind:?} off={dst_off} partial={partial:?}"
    );
    assert_eq!(
        a, b,
        "{label}: buffer kind={kind:?} off={dst_off} partial={partial:?} ret={ra}"
    );
}

#[test]
fn dictionary_and_prefix_variants() {
    let mut r = Rng::new(4242);
    for round in 0..60 {
        let dict_len = [
            0usize, 1, 3, 4, 100, 5000, 65534, 65535, 65536, 70000, 140000,
        ][round % 11];
        let hist = mixed(dict_len + 50_000, 1000 + round as u64);
        let (dictb, rest) = hist.split_at(dict_len);
        let blocklen = 1 + r.below(rest.len() as u64) as usize;
        let block = &rest[..blocklen.min(rest.len())];
        // compress `block` with the oracle having `dictb` as ext dictionary: build via stream
        let mut st = lz4_oracle::Stream::new();
        let dsl = if dict_len > 0 {
            unsafe { st.load_dict(dictb) }
        } else {
            0
        };
        let _ = dsl;
        let mut cbuf = vec![0u8; rs_lz4::compress_bound(block.len() as i32) as usize];
        // ext dictionary compress: the dict is held in a different allocation than `block`
        let blk_copy = block.to_vec();
        let n = unsafe {
            st.compress_fast_continue(blk_copy.as_ptr(), blk_copy.len() as i32, &mut cbuf, 1)
        };
        let comp = cbuf[..n.max(0) as usize].to_vec();
        // the effective dictionary is the last 64 KiB of dictb
        let eff = if dictb.len() > 65536 {
            &dictb[dictb.len() - 65536..]
        } else {
            dictb
        };

        for mutate_it in [false, true] {
            let src = if mutate_it {
                mutate(&comp, &mut r)
            } else {
                comp.clone()
            };
            for extra in [0usize, 5, 40, 3000] {
                let cap = block.len() + extra;
                // ext dict
                {
                    let buf = vec![FILL; cap];
                    cmp_dict(
                        &format!("ext r{round}"),
                        &src,
                        &buf,
                        0,
                        lz4_oracle::DictKind::Ext(eff),
                        Dict::Ext(eff),
                        None,
                    );
                    cmp_dict(
                        &format!("pext r{round}"),
                        &src,
                        &buf,
                        0,
                        lz4_oracle::DictKind::Ext(eff),
                        Dict::Ext(eff),
                        Some((cap / 2) as i32),
                    );
                }
                // prefix: buf = [dict | out]
                {
                    let mut buf = Vec::with_capacity(eff.len() + cap);
                    buf.extend_from_slice(eff);
                    buf.resize(eff.len() + cap, FILL);
                    cmp_dict(
                        &format!("prefix r{round}"),
                        &src,
                        &buf,
                        eff.len(),
                        lz4_oracle::DictKind::Prefix(eff.len()),
                        Dict::Prefix(eff.len()),
                        None,
                    );
                    cmp_dict(
                        &format!("pprefix r{round}"),
                        &src,
                        &buf,
                        eff.len(),
                        lz4_oracle::DictKind::Prefix(eff.len()),
                        Dict::Prefix(eff.len()),
                        Some((cap / 2) as i32),
                    );
                }
                // prefix claim shorter than the real history (small prefix variant)
                if eff.len() > 10 {
                    let k = eff.len() / 3;
                    let mut buf = Vec::with_capacity(eff.len() + cap);
                    buf.extend_from_slice(eff);
                    buf.resize(eff.len() + cap, FILL);
                    cmp_dict(
                        &format!("prefixk r{round}"),
                        &src,
                        &buf,
                        eff.len(),
                        lz4_oracle::DictKind::Prefix(k),
                        Dict::Prefix(k),
                        None,
                    );
                }
            }
        }
    }
}

#[test]
fn with_prefix64k_variant() {
    let hist = mixed(70_000 + 60_000, 55);
    let (dictb, rest) = hist.split_at(70_000);
    let eff = &dictb[dictb.len() - 65536..];
    let block = &rest[..30_000];
    let mut st = lz4_oracle::Stream::new();
    unsafe { st.load_dict(eff) };
    let blk = block.to_vec();
    let mut cbuf = vec![0u8; rs_lz4::compress_bound(blk.len() as i32) as usize];
    let n = unsafe { st.compress_fast_continue(blk.as_ptr(), blk.len() as i32, &mut cbuf, 1) };
    let comp = &cbuf[..n as usize];
    for off in [65536usize, 70000] {
        let mut buf = vec![FILL; off + block.len() + 10];
        buf[off - 65536..off].copy_from_slice(eff);
        let mut a = buf.clone();
        let mut b = buf.clone();
        let ra = lz4_oracle::decompress_safe_with_prefix64k(comp, &mut a, off);
        let rb = rs_lz4::decode::decompress_safe_with_prefix64k(comp, &mut b, off);
        assert_eq!(ra, rb);
        assert_eq!(a, b);
        assert_eq!(&b[off..off + block.len()], block);
    }
}

#[test]
fn decompress_fast_legacy() {
    for s in corpus()
        .into_iter()
        .filter(|s| s.data.len() <= 300_000 && !s.data.is_empty())
    {
        let c = comp(&s.data);
        let n = s.data.len();
        for cap in [n, n + 3, n.saturating_sub(1), n / 2] {
            let mut a = vec![FILL; cap];
            let mut b = vec![FILL; cap];
            let ra = lz4_oracle::decompress_fast_ex(&c, &mut a, 0, lz4_oracle::DictKind::None);
            let rb = rs_lz4::decode::decompress_fast(&c, &mut b);
            assert_eq!(ra, rb, "{} cap={cap}", s.name);
            if ra >= 0 {
                assert_eq!(a, b);
            }
        }
    }
    assert_eq!(
        rs_lz4::decode::decoder_ring_buffer_size(10),
        65536 + 14 + 16
    );
    assert_eq!(rs_lz4::decode::decoder_ring_buffer_size(-1), 0);
}
