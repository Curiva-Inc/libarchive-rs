//! Fixed-seed mutation tests: every reference archive is mutated (raw bytes, header
//! fields with the header CRC repaired, data bytes, truncations) and the Rust reader
//! must agree with the C reader on every observable result.

use rar_difftest::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

fn crc32(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB88320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn vint(d: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..9 {
        let b = *d.get(*p)?;
        *p += 1;
        v |= ((b & 0x7f) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    Some(v)
}

/// RAR5: (header start incl. crc, header end) spans and data spans of the original.
fn spans5(d: &[u8]) -> (Vec<(usize, usize)>, Vec<(usize, usize)>) {
    let mut hs = vec![];
    let mut ds = vec![];
    let mut p = d
        .windows(8)
        .position(|w| w == b"Rar!\x1a\x07\x01\x00")
        .map(|i| i + 8)
        .unwrap_or(d.len());
    while p + 8 < d.len() {
        let start = p;
        let mut q = p + 4;
        let Some(hsz) = vint(d, &mut q) else { break };
        let end = q + hsz as usize;
        if end > d.len() {
            break;
        }
        let mut r = q;
        let _ty = vint(d, &mut r);
        let flags = vint(d, &mut r).unwrap_or(0);
        let mut data = 0u64;
        if flags & 1 != 0 {
            let _ = vint(d, &mut r);
        }
        if flags & 2 != 0 {
            data = vint(d, &mut r).unwrap_or(0);
        }
        hs.push((start, end));
        if data > 0 {
            ds.push((end, (end + data as usize).min(d.len())));
        }
        p = end + data as usize;
    }
    (hs, ds)
}

fn fix5(d: &mut [u8], hs: &[(usize, usize)]) {
    for &(s, e) in hs {
        if e <= d.len() && s + 4 < e {
            let c = crc32(0, &d[s + 4..e]);
            d[s..s + 4].copy_from_slice(&c.to_le_bytes());
        }
    }
}

/// RAR3/4: header spans (start, end) and data spans.
fn spans4(d: &[u8]) -> (Vec<(usize, usize)>, Vec<(usize, usize)>) {
    let mut hs = vec![];
    let mut ds = vec![];
    let mut p = d
        .windows(7)
        .position(|w| w == b"Rar!\x1a\x07\x00")
        .map(|i| i + 7)
        .unwrap_or(d.len());
    while p + 7 <= d.len() {
        let ty = d[p + 2];
        let flags = u16::from_le_bytes([d[p + 3], d[p + 4]]);
        let size = u16::from_le_bytes([d[p + 5], d[p + 6]]) as usize;
        if size < 7 || p + size > d.len() {
            break;
        }
        let mut add = 0usize;
        if flags & 0x8000 != 0 && size >= 11 {
            add = u32::from_le_bytes([d[p + 7], d[p + 8], d[p + 9], d[p + 10]]) as usize;
        }
        if ty == 0x74 && size >= 11 {
            add = u32::from_le_bytes([d[p + 7], d[p + 8], d[p + 9], d[p + 10]]) as usize;
        }
        hs.push((p, p + size));
        if add > 0 {
            ds.push((p + size, (p + size + add).min(d.len())));
        }
        p += size + add;
    }
    (hs, ds)
}

fn fix4(d: &mut [u8], hs: &[(usize, usize)]) {
    for &(s, e) in hs {
        if e <= d.len() && s + 7 <= e {
            // CRC16 = low 16 bits of crc32 over the header starting at the type byte.
            let c = crc32(0, &d[s + 2..e]) as u16;
            d[s..s + 2].copy_from_slice(&c.to_le_bytes());
        }
    }
}

fn mutate(orig: &[u8], rng: &mut Rng, v5: bool) -> (Vec<u8>, &'static str) {
    let (hs, ds) = if v5 { spans5(orig) } else { spans4(orig) };
    let mut d = orig.to_vec();
    let kind = rng.below(100);
    let pick_in = |rng: &mut Rng, spans: &[(usize, usize)], d: &[u8]| -> usize {
        if spans.is_empty() {
            rng.below(d.len())
        } else {
            let (s, e) = spans[rng.below(spans.len())];
            s + rng.below(e.saturating_sub(s).max(1))
        }
    };
    let label;
    if kind < 15 {
        label = "raw";
        for _ in 0..1 + rng.below(3) {
            let p = rng.below(d.len());
            d[p] ^= 1 << rng.below(8);
        }
    } else if kind < 60 {
        label = "header+crc";
        for _ in 0..1 + rng.below(3) {
            let p = pick_in(rng, &hs, &d);
            if p < d.len() {
                match rng.below(4) {
                    0 => d[p] ^= 1 << rng.below(8),
                    1 => d[p] = rng.next() as u8,
                    2 => d[p] = d[p].wrapping_add(1),
                    _ => d[p] = d[p].wrapping_sub(1),
                }
            }
        }
        if v5 {
            fix5(&mut d, &hs)
        } else {
            fix4(&mut d, &hs)
        }
    } else if kind < 85 {
        label = "data";
        for _ in 0..1 + rng.below(3) {
            let p = pick_in(rng, &ds, &d);
            if p < d.len() {
                match rng.below(3) {
                    0 => d[p] ^= 1 << rng.below(8),
                    1 => d[p] = rng.next() as u8,
                    _ => d[p] = d[p].wrapping_add(1),
                }
            }
        }
    } else if kind < 93 {
        label = "truncate";
        let n = rng.below(d.len());
        d.truncate(n);
    } else if kind < 97 {
        label = "trunc+hdr";
        let p = pick_in(rng, &hs, &d);
        d.truncate(p);
    } else {
        label = "dupzero";
        let p = rng.below(d.len());
        let n = rng.below(64.min(d.len() - p) + 1);
        if rng.below(2) == 0 {
            for b in &mut d[p..p + n] {
                *b = 0;
            }
        } else {
            for b in &mut d[p..p + n] {
                *b = 0xff;
            }
        }
    }
    (d, label)
}

fn run(family: &str, v5: bool, count_default: usize) {
    let count: usize = std::env::var("RAR_MUTATIONS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(count_default);
    let seed: u64 = std::env::var("RAR_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let wd = Watchdog::start(120);
    let names: Vec<String> = rar_uu_names()
        .into_iter()
        .filter(|n| (n.contains("rar5") == v5) || n.contains("splitted") && !v5)
        .filter(|n| {
            let b = load_uu(n);
            if v5 {
                b.windows(8).any(|w| w == b"Rar!\x1a\x07\x01\x00")
            } else {
                b.windows(7).any(|w| w == b"Rar!\x1a\x07\x00")
            }
        })
        .collect();
    assert!(!names.is_empty());
    let archives: Vec<(String, Vec<u8>)> = names
        .into_iter()
        .map(|n| {
            let b = load_uu(&n);
            (n, b)
        })
        .collect();
    let mut rng = Rng(0x9E3779B97F4A7C15 ^ seed.wrapping_mul(0xA24BAED4963EE407));
    let mut fails: Vec<String> = vec![];
    let mut outcomes = std::collections::BTreeMap::<String, usize>::new();
    let mut kinds = std::collections::BTreeMap::<&str, (usize, usize)>::new();
    for i in 0..count {
        let (name, orig) = &archives[i % archives.len()];
        let (m, label) = mutate(orig, &mut rng, v5);
        let mode = match rng.below(6) {
            0 => Mode::Skip,
            1 => Mode::Alternate,
            2 => Mode::AlternateOdd,
            _ => Mode::Full,
        };
        let chunk = match rng.below(4) {
            0 => Some(7),
            1 => Some(4096),
            _ => None,
        };
        wd.case(format!(
            "{family} #{i} seed {seed} {name} {label} {mode:?} {chunk:?}"
        ));
        let o = Opts {
            mode,
            chunk,
            format: if v5 { "rar5" } else { "rar" },
            ..Default::default()
        };
        let c = read_c(&Input::Memory(&m), &o);
        let r = read_rust(&Input::Memory(&m), &o);
        {
            let key = format!(
                "ents>0:{} data>0:{} data_end:{:?} end:{}",
                !c.ents.is_empty(),
                c.ents
                    .iter()
                    .any(|e| e.blocks.iter().any(|b| !b.1.is_empty())),
                c.ents.iter().map(|e| e.data_end.code).max(),
                c.end.code
            );
            *outcomes.entry(key).or_default() += 1;
        }
        let e = kinds.entry(label).or_default();
        e.0 += 1;
        if let Some(d) = diff(&c, &r) {
            e.1 += 1;
            let p = write_tmp(&format!("{family}-{seed}-{i}.bin"), &m);
            fails.push(format!(
                "#{i} {name} {label} {mode:?} {chunk:?} -> {}: {d}",
                p.display()
            ));
        }
    }
    eprintln!("{family}: {count} mutations; per kind (total, diffs): {kinds:?}");
    eprintln!("outcomes: {outcomes:#?}");
    for f in fails.iter().take(25) {
        eprintln!("FAIL {}", &f[..f.len().min(600)]);
    }
    assert!(
        fails.is_empty(),
        "{} of {count} mutated cases differ",
        fails.len()
    );
}

#[test]
fn mutate_rar5() {
    run("rar5", true, 3500);
}

#[test]
fn mutate_rar4() {
    run("rar4", false, 3500);
}

/// Mutates one volume of each reference multi-volume set and reads the whole set.
fn run_volumes(family: &str, v5: bool, count_default: usize) {
    let count: usize = std::env::var("RAR_MUTATIONS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(count_default);
    let seed: u64 = std::env::var("RAR_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let wd = Watchdog::start(120);
    let sets: Vec<(&str, Vec<Vec<u8>>)> = volume_groups()
        .into_iter()
        .filter(|(g, _)| g.starts_with("rar5") == v5)
        .map(|(g, l)| (g, l.iter().map(|n| load_uu(n)).collect()))
        .collect();
    assert!(!sets.is_empty());
    let mut rng = Rng(0x1234_5678_9ABC_DEF1 ^ seed.wrapping_mul(0xA24BAED4963EE407));
    let mut fails: Vec<String> = vec![];
    let mut deep = 0usize;
    for i in 0..count {
        let (g, vols) = &sets[i % sets.len()];
        let which = rng.below(vols.len());
        let (m, label) = mutate(&vols[which], &mut rng, v5);
        let mut mode = match rng.below(5) {
            0 => Mode::Skip,
            1 => Mode::Alternate,
            2 => Mode::AlternateOdd,
            3 => Mode::Seek,
            _ => Mode::Full,
        };
        // Seeking through volumes whose headers were rewritten (valid CRC, inconsistent
        // names or sizes) makes the C index its block table at `cursor - 1` with `cursor == 0`
        // (an out-of-bounds read): only seek in sets whose headers are intact.
        if mode == Mode::Seek && !matches!(label, "data" | "truncate" | "raw") {
            mode = Mode::Full;
        }
        wd.case(format!(
            "{family} #{i} seed {seed} {g} vol {which} {label} {mode:?}"
        ));
        let files: Vec<_> = vols
            .iter()
            .enumerate()
            .map(|(k, v)| {
                let bytes = if k == which { &m } else { v };
                write_tmp(&format!("{family}-{k}.vol"), bytes)
            })
            .collect();
        let o = Opts {
            mode,
            format: if v5 { "rar5" } else { "rar" },
            ..Default::default()
        };
        let c = read_c(&Input::Files(&files), &o);
        let r = read_rust(&Input::Files(&files), &o);
        if c.ents
            .iter()
            .any(|e| e.blocks.iter().any(|b| !b.1.is_empty()))
        {
            deep += 1;
        }
        if let Some(d) = diff(&c, &r) {
            let keep: Vec<_> = vols
                .iter()
                .enumerate()
                .map(|(k, v)| {
                    write_tmp(
                        &format!("{family}-{seed}-{i}-{k}.vol"),
                        if k == which { &m } else { v },
                    )
                })
                .collect();
            fails.push(format!(
                "#{i} {g} vol {which} {label} {mode:?} -> {}: {d}",
                keep[0].display()
            ));
        }
    }
    eprintln!("{family}: {count} volume-set mutations, {deep} produced data");
    for f in fails.iter().take(25) {
        eprintln!("FAIL {f}");
    }
    assert!(
        fails.is_empty(),
        "{} of {} mutated sets differ",
        fails.len(),
        count
    );
}

#[test]
fn mutate_rar4_volumes() {
    run_volumes("rar4vol", false, 1500);
}

#[test]
fn mutate_rar5_volumes() {
    run_volumes("rar5vol", true, 1500);
}
