//! Mutated / truncated / garbage input differential tests (fixed seeds).
mod common;
use common::*;
use zstd_oracle::safe::{compress, train_dict, CParams};
use zstd_oracle::*;

const MUTANTS_PER_SAMPLE: usize = 2500;

struct Sample {
    name: &'static str,
    plain: Vec<u8>,
    frame: Vec<u8>,
    dict: Option<Vec<u8>>,
}

fn build_samples() -> Vec<Sample> {
    let mut v = Vec::new();
    let mk = |name, plain: Vec<u8>, level, params: Vec<(i32, i32)>, dict: Option<Vec<u8>>| {
        let frame = compress(
            &plain,
            &CParams {
                level,
                params,
                dict: dict.clone(),
                ..Default::default()
            },
        );
        Sample {
            name,
            plain,
            frame,
            dict,
        }
    };
    v.push(mk(
        "text-L3-ck",
        gen_text(20_000, 101),
        3,
        vec![(ZSTD_c_checksumFlag, 1)],
        None,
    ));
    v.push(mk("binary-L1", gen_binary(9_000, 102), 1, vec![], None));
    v.push(mk(
        "skewed-L5",
        gen_skewed(40_000, 103),
        5,
        vec![(ZSTD_c_checksumFlag, 1)],
        None,
    ));
    v.push(mk("records-L9", gen_records(60_000, 104), 9, vec![], None));
    v.push(mk(
        "mixed-L15-multiblock",
        gen_mixed(300_000, 105),
        15,
        vec![(ZSTD_c_checksumFlag, 1)],
        None,
    ));
    v.push(mk("zeros-L19", gen_zeros(150_000), 19, vec![], None));
    v.push(mk(
        "text-nocontent",
        gen_text(30_000, 106),
        7,
        vec![(ZSTD_c_contentSizeFlag, 0)],
        None,
    ));
    v.push(mk(
        "far-L3-win22",
        gen_far_repeats(500_000, 107),
        3,
        vec![(ZSTD_c_windowLog, 22)],
        None,
    ));
    let samples: Vec<Vec<u8>> = (0..200)
        .map(|i| gen_records(900 + (i % 5) * 200, 500 + i as u64))
        .collect();
    let dict = train_dict(&samples, 6000).unwrap();
    v.push(mk(
        "dict-records",
        gen_records(25_000, 108),
        3,
        vec![(ZSTD_c_checksumFlag, 1)],
        Some(dict),
    ));
    v
}

fn run_one(s: &Sample, input: &[u8], out_cap: usize) -> Result<(), String> {
    oneshot_compare(input, out_cap, s.dict.as_deref())?;
    oneshot_compare(input, s.plain.len() + 300_000, s.dict.as_deref())?;
    let cfg = match &s.dict {
        Some(d) => Cfg {
            dict: DictMode::DDict(d.clone()),
            ..Default::default()
        },
        None => Cfg::default(),
    };
    stream_compare(&cfg, input, 4096, 131072, s.plain.len())?;
    stream_compare(&cfg, input, 7, 4096, s.plain.len()).map(|_| ())?;
    if input.len() < 12_000 {
        stream_compare(&cfg, input, 1, 1, s.plain.len())?;
    }
    if let Some(d) = &s.dict {
        let cfg = Cfg {
            dict: DictMode::Load(d.clone()),
            ..Default::default()
        };
        stream_compare(&cfg, input, 131072, 3000, s.plain.len())?;
    }
    Ok(())
}

#[test]
fn mutated_frames() {
    let samples = build_samples();
    let mut total = 0usize;
    let mut failures = Vec::new();
    for s in &samples {
        let mut rng = Rng::new(0xC0FFEE ^ s.plain.len() as u64);
        for i in 0..MUTANTS_PER_SAMPLE {
            let m = mutate(&s.frame, &mut rng);
            total += 1;
            let cap = if i % 3 == 0 {
                s.plain.len()
            } else {
                s.plain.len() + 1
            };
            if let Err(e) = run_one(s, &m, cap) {
                if failures.len() < 12 {
                    failures.push(format!("{} mutant#{i} (len {}): {e}", s.name, m.len()));
                } else if failures.len() == 12 {
                    failures.push("...".into());
                }
                if failures.len() > 12 {
                    break;
                }
            }
        }
    }
    eprintln!("mutated frames checked: {total}");
    assert!(
        failures.is_empty(),
        "{} divergences:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn truncated_frames() {
    let samples = build_samples();
    let mut total = 0usize;
    let mut failures = Vec::new();
    for s in &samples {
        let mut rng = Rng::new(0xBEEF ^ s.frame.len() as u64);
        let mut cuts: Vec<usize> = (0..s.frame.len().min(40)).collect();
        for k in 1..=3 {
            cuts.push(s.frame.len().saturating_sub(k));
        }
        while cuts.len() < MUTANTS_PER_SAMPLE.min(s.frame.len() * 2 + 100) {
            cuts.push(rng.below(s.frame.len()));
        }
        for &n in &cuts {
            total += 1;
            if let Err(e) = run_one(s, &s.frame[..n], s.plain.len()) {
                if failures.len() < 12 {
                    failures.push(format!("{} cut@{n}: {e}", s.name));
                }
            }
        }
    }
    eprintln!("truncated frames checked: {total}");
    assert!(
        failures.is_empty(),
        "{} divergences:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn mutated_multi_frame_streams() {
    let a = gen_text(20_000, 201);
    let b = gen_records(15_000, 202);
    let frames = [
        compress(
            &a,
            &CParams {
                level: 3,
                params: vec![(ZSTD_c_checksumFlag, 1)],
                ..Default::default()
            },
        ),
        skippable_frame(3, b"hello skippable"),
        compress(
            &b,
            &CParams {
                level: 6,
                ..Default::default()
            },
        ),
    ];
    let src: Vec<u8> = frames.concat();
    let total_len = a.len() + b.len();
    let mut rng = Rng::new(0xFACE);
    let mut failures = Vec::new();
    for i in 0..MUTANTS_PER_SAMPLE {
        let m = mutate(&src, &mut rng);
        let go = || -> Result<(), String> {
            oneshot_compare(&m, total_len, None)?;
            oneshot_compare(&m, total_len + 300_000, None)?;
            stream_compare(&Cfg::default(), &m, 4096, 131072, total_len)?;
            stream_compare(&Cfg::default(), &m, 5, 4096, total_len)?;
            info_compare(&m)?;
            Ok(())
        };
        if let Err(e) = go() {
            if failures.len() < 12 {
                failures.push(format!("multi mutant#{i}: {e}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} divergences:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn garbage_inputs() {
    let mut rng = Rng::new(0x6A5B);
    let mut failures = Vec::new();
    let magic = [0x28u8, 0xB5, 0x2F, 0xFD];
    let mut total = 0;
    for i in 0..12_000 {
        let len = match rng.below(4) {
            0 => rng.below(16),
            1 => rng.below(64),
            2 => rng.below(600),
            _ => rng.below(5000),
        };
        let mut g: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        match i % 5 {
            0 => {} // pure garbage
            1 => {
                for (k, m) in magic.iter().enumerate() {
                    if k < g.len() {
                        g[k] = *m;
                    }
                }
            }
            2 => {
                // valid magic and plausible frame header descriptor
                let mut h = magic.to_vec();
                h.push([0x00u8, 0x20, 0x24, 0x60, 0xE4, 0x04, 0x44, 0xC4][rng.below(8)]);
                h.extend(g);
                g = h;
            }
            3 => {
                // skippable-frame magic with random size field
                let mut h = (0x184D2A50u32 + rng.below(16) as u32)
                    .to_le_bytes()
                    .to_vec();
                h.extend_from_slice(&(rng.below(200) as u32).to_le_bytes());
                h.extend(g);
                g = h;
            }
            _ => {
                // valid header then block headers: type bits random, last-block mixes
                let mut h = magic.to_vec();
                h.extend_from_slice(&[0x20, rng.byte() % 128]);
                for _ in 0..(1 + rng.below(4)) {
                    let sz = rng.below(300) as u32;
                    let ty = rng.below(4) as u32;
                    let last = rng.below(2) as u32;
                    let bh = (sz << 3) | (ty << 1) | last;
                    h.extend_from_slice(&bh.to_le_bytes()[..3]);
                    h.extend((0..sz.min(200)).map(|_| rng.byte()));
                }
                h.extend(g);
                g = h;
            }
        }
        total += 1;
        let go = || -> Result<(), String> {
            info_compare(&g)?;
            oneshot_compare(&g, 4096, None)?;
            oneshot_compare(&g, 400_000, None)?;
            stream_compare(&Cfg::default(), &g, 4096, 4096, 4096)?;
            stream_compare(&Cfg::default(), &g, 3, 131072, 4096)?;
            Ok(())
        };
        if let Err(e) = go() {
            if failures.len() < 12 {
                failures.push(format!("garbage#{i} len {}: {e}", g.len()));
            }
        }
    }
    eprintln!("garbage inputs checked: {total}");
    assert!(
        failures.is_empty(),
        "{} divergences:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
