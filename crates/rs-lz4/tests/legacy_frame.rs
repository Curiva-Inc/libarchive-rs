//! Legacy LZ4 frame (magic 0x184C2102): encoder bytes against the `lz4 -l` recipe built from
//! the oracle's block compressor, decoder against a reference loop built from the oracle's
//! block decoder (the loop mirrors libarchive's lz4_filter_read_legacy_stream).
mod common;
use common::*;
use lz4_oracle as o;
use rs_lz4::legacy;

fn oracle_legacy(src: &[u8], level: i32) -> Vec<u8> {
    let mut out = 0x184C_2102u32.to_le_bytes().to_vec();
    let bound_big = o::compress_bound(legacy::BLOCK_SIZE as i32) as usize;
    for chunk in src.chunks(legacy::BLOCK_SIZE) {
        let mut b = vec![0u8; bound_big];
        let n = if level < 3 {
            o::compress_fast(chunk, &mut b, 1)
        } else {
            o::compress_hc(chunk, &mut b, level)
        };
        assert!(n > 0);
        out.extend((n as u32).to_le_bytes());
        out.extend_from_slice(&b[..n as usize]);
    }
    out
}

#[test]
fn encoder_matches_lz4_tool_recipe() {
    let mut cases: Vec<(String, Vec<u8>, Vec<i32>)> = vec![];
    for s in corpus().into_iter().filter(|s| s.data.len() < 300_000) {
        cases.push((s.name, s.data, vec![1, 2, 3, 6, 9, 12]));
    }
    cases.push(("8M".into(), mixed(legacy::BLOCK_SIZE, 1), vec![1, 3, 9]));
    cases.push(("8M+1".into(), mixed(legacy::BLOCK_SIZE + 1, 2), vec![1, 3]));
    cases.push(("8M-1".into(), text(legacy::BLOCK_SIZE - 1, 3), vec![1, 9]));
    cases.push(("20M".into(), mixed(20 << 20, 4), vec![1, 3, 9]));
    for (name, data, levels) in &cases {
        for &l in levels {
            let a = oracle_legacy(data, l);
            let b = legacy::compress(data, l);
            assert!(
                a == b,
                "{name} level {l}: legacy stream differs ({} vs {} bytes)",
                a.len(),
                b.len()
            );
        }
    }
    // empty input gives the bare magic
    assert_eq!(
        legacy::compress(&[], 1),
        0x184C_2102u32.to_le_bytes().to_vec()
    );
}

#[derive(Debug, PartialEq, Eq)]
enum Ref {
    Ok(Vec<u8>, usize),
    Truncated,
    Failed,
}

fn reference(input: &[u8]) -> Option<Ref> {
    if input.len() < 4
        || u32::from_le_bytes([input[0], input[1], input[2], input[3]]) != 0x184C_2102
    {
        return None;
    }
    let bound = o::compress_bound(legacy::BLOCK_SIZE as i32) as u32;
    let mut pos = 4;
    let mut out = vec![];
    let mut first = true;
    loop {
        if input.len() - pos < 4 {
            return Some(if first {
                Ref::Truncated
            } else {
                Ref::Ok(out, pos)
            });
        }
        let c = u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]]);
        if c > bound {
            return Some(Ref::Ok(out, pos));
        }
        let c = c as usize;
        if input.len() - pos < 4 + c {
            return Some(Ref::Truncated);
        }
        let mut buf = vec![0u8; legacy::BLOCK_SIZE];
        let n = o::decompress_safe(&input[pos + 4..pos + 4 + c], &mut buf);
        if n < 0 {
            return Some(Ref::Failed);
        }
        out.extend_from_slice(&buf[..n as usize]);
        pos += 4 + c;
        first = false;
    }
}

fn check(label: &str, input: &[u8]) {
    let want = reference(input);
    let got = legacy::decompress_stream(input).map(|r| match r {
        Ok((v, n)) => Ref::Ok(v, n),
        Err(legacy::Error::Truncated) => Ref::Truncated,
        Err(legacy::Error::DecompressionFailed) => Ref::Failed,
    });
    assert!(
        want == got,
        "{label}: decoder differs (len {}): want {:?} got {:?}",
        input.len(),
        want.as_ref().map(summ),
        got.as_ref().map(summ)
    );
}

fn summ(r: &Ref) -> String {
    match r {
        Ref::Ok(v, n) => format!("Ok(out {} bytes, consumed {n})", v.len()),
        Ref::Truncated => "Truncated".into(),
        Ref::Failed => "Failed".into(),
    }
}

#[test]
fn decoder_valid_roundtrip_and_concatenation() {
    for s in corpus().into_iter().filter(|s| s.data.len() < 300_000) {
        for l in [1, 9] {
            let enc = legacy::compress(&s.data, l);
            if s.data.is_empty() {
                // libarchive reports a bare magic as "truncated lz4 input"
                assert_eq!(
                    legacy::decompress_stream(&enc),
                    Some(Err(legacy::Error::Truncated))
                );
                check(&s.name, &enc);
                continue;
            }
            let (out, used) = legacy::decompress_stream(&enc).expect("magic").expect("ok");
            assert_eq!(out, s.data, "{} roundtrip", s.name);
            assert_eq!(used, enc.len());
            check(&s.name, &enc);
            // followed by another frame magic: stops before it
            let mut cat = enc.clone();
            cat.extend(0x184D_2204u32.to_le_bytes());
            cat.extend(random(30, 5));
            let (out2, used2) = legacy::decompress_stream(&cat).unwrap().unwrap();
            assert_eq!(
                (out2, used2),
                (s.data.clone(), enc.len()),
                "{} concatenation",
                s.name
            );
            check(&s.name, &cat);
        }
    }
    let big = mixed(legacy::BLOCK_SIZE + 12345, 6);
    let enc = legacy::compress(&big, 1);
    let (out, _) = legacy::decompress_stream(&enc).unwrap().unwrap();
    assert!(out == big, "multi-block roundtrip");
    // the reader must agree with itself on a non-legacy magic
    assert!(legacy::decompress_stream(&0x184D_2204u32.to_le_bytes()).is_none());
    assert!(legacy::decompress_stream(&[]).is_none());
}

#[test]
fn decoder_truncated_and_mutated() {
    let datas = [
        text(5000, 1),
        mixed(30_000, 2),
        random(2000, 3),
        runs(9000, 4),
        vec![7u8; 1],
    ];
    for (si, data) in datas.iter().enumerate() {
        let enc = legacy::compress(data, if si % 2 == 0 { 1 } else { 9 });
        for n in 0..enc.len().min(400) {
            check(&format!("trunc#{si}/{n}"), &enc[..n]);
        }
        for n in (0..enc.len()).step_by(37) {
            check(&format!("trunc#{si}/{n}"), &enc[..n]);
        }
        let mut r = Rng::new(40 + si as u64);
        for k in 0..2000 {
            let mut m = enc.clone();
            match r.below(5) {
                0 => {
                    for _ in 0..1 + r.below(4) {
                        let i = r.below(m.len() as u64) as usize;
                        m[i] = r.next() as u8;
                    }
                }
                1 => {
                    for _ in 0..1 + r.below(3) {
                        let i = r.below(m.len() as u64) as usize;
                        m[i] ^= 1 << r.below(8);
                    }
                }
                2 => {
                    // corrupt the size field of the first block
                    let i = 4 + r.below(4) as usize;
                    m[i] = [0x00, 0xFF, 0x7F, 0x80][r.below(4) as usize];
                }
                3 => {
                    let n = r.below(m.len() as u64) as usize;
                    m.truncate(n);
                    m.extend(random(r.below(10) as usize, r.next()));
                }
                _ => {
                    let j = random(1 + r.below(20) as usize, r.next());
                    m.extend(j);
                }
            }
            check(&format!("mut#{si}/{k}"), &m);
        }
    }
    // garbage after the magic
    let mut r = Rng::new(50);
    for k in 0..2000 {
        let mut g = 0x184C_2102u32.to_le_bytes().to_vec();
        g.extend(random(r.below(60) as usize, r.next()));
        check(&format!("garbage#{k}"), &g);
    }
}
