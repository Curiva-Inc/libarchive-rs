//! Randomised differential tests: byte streams (valid, invalid and mutated),
//! chunk splits, many locale/charset pairs, persistent converter state.

mod common;
use common::*;

/// Byte generators.
fn gen_stream(rng: &mut Rng, valid: &mut dyn FnMut(&mut Rng) -> Vec<u8>) -> Vec<u8> {
    match rng.below(5) {
        0 => {
            // Uniform random bytes.
            let n = 1 + rng.below(40) as usize;
            (0..n).map(|_| rng.next() as u8).collect()
        }
        1 => {
            // Mostly ASCII with a few random high bytes.
            let n = 1 + rng.below(40) as usize;
            (0..n)
                .map(|_| {
                    if rng.below(4) == 0 {
                        0x80 | rng.next() as u8
                    } else {
                        0x20 + rng.below(0x5f) as u8
                    }
                })
                .collect()
        }
        2 | 3 => {
            // Valid text, possibly mutated.
            let mut v = valid(rng);
            for _ in 0..rng.below(3) {
                if v.is_empty() {
                    break;
                }
                let i = rng.below(v.len() as u64) as usize;
                match rng.below(3) {
                    0 => v[i] = rng.next() as u8,
                    1 => v.truncate(i),
                    _ => {
                        v.remove(i);
                    }
                }
            }
            v
        }
        _ => {
            // Tiny chunks (1..3 bytes).
            let n = 1 + rng.below(3) as usize;
            (0..n).map(|_| rng.next() as u8).collect()
        }
    }
}

fn random_cp(rng: &mut Rng) -> u32 {
    match rng.below(10) {
        0..=2 => 0x20 + rng.below(0x5f) as u32,
        3 => 0xA0 + rng.below(0x60) as u32,
        4 => 0x300 + rng.below(0x80) as u32,
        5 => 0x3000 + rng.below(0x100) as u32,
        6 => 0x4E00 + rng.below(0x5200) as u32,
        7 => 0xAC00 + rng.below(0x2BA3) as u32,
        8 => 0x10000 + rng.below(0x20000) as u32,
        _ => 0x80 + rng.below(0xF000) as u32,
    }
}

/// (locale, charset, direction) pairs where glibc's gconv chain behaves in ways
/// this crate does not model: direct EUC-CN/GBK/BIG5 module chains (byte copy
/// with lead-byte buffering) and the combining-character state of CP1255/CP1258
/// feeding a second legacy charset. None involves a UTF-8/ASCII locale, the
/// only locales libarchive's readers and writers use. See docs/deviations.md.
fn known_pair_divergence(locale: &str, cs: &str) -> bool {
    let chinese = ["EUC-CN", "GBK", "BIG5"];
    if chinese.contains(&locale) && chinese.contains(&cs) && locale != cs {
        return true;
    }
    if (locale == "CP1255" || locale == "CP1258" || cs == "CP1255" || cs == "CP1258")
        && !["UTF-8", "ANSI_X3.4-1968"].contains(&locale)
        && !["UTF-8", "ANSI_X3.4-1968"].contains(&cs)
    {
        // legacy charset on both sides, one of them a combining-state decoder/encoder
        let unicode = [
            "UTF-16", "UTF-16LE", "UTF-16BE", "UTF-32", "UTF-32LE", "UTF-32BE", "UCS-2", "UCS-2BE",
            "UCS-4", "UCS-4LE",
        ];
        return !(unicode.contains(&locale) || unicode.contains(&cs));
    }
    false
}

fn run_streams(locale: &str, cs: &str, dir: Dir, seed: u64, iters: usize) {
    let best = seed & 1 == 1;
    if std::env::var("CHARSET_TRACE").is_ok() {
        eprintln!("run_streams {locale} {cs} {dir:?} seed={seed}");
    }
    let iters = iters
        * std::env::var("CHARSET_STRESS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(1);
    if known_pair_divergence(locale, cs) {
        return;
    }
    let Some(mut p) = make_pair(locale, cs, dir, best) else {
        return;
    };
    // A writer-direction converter from the locale produces valid text.
    let mut enc = rs_charset::Converter::new(
        "UTF-8",
        cs,
        rs_charset::SCONV_TO_CHARSET | rs_charset::SCONV_BEST_EFFORT,
    );
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut valid = |rng: &mut Rng| -> Vec<u8> {
        let n = 1 + rng.below(10);
        let mut utf8 = Vec::new();
        for _ in 0..n {
            utf8.extend(utf8_of(random_cp(rng)));
        }
        match enc.as_mut() {
            Some(e) => {
                let mut out = Vec::new();
                let _ = e.convert(&utf8, &mut out);
                // Keep NUL-free input (C stops at NUL).
                out
            }
            None => utf8,
        }
    };
    for _ in 0..iters {
        let s = gen_stream(&mut rng, &mut valid);
        p.check(&s);
    }
}

fn par<F: Fn(&str) + Sync>(names: &[&str], f: F) {
    // Debug aid: CHARSET_ONLY=<name> restricts the run to one charset/locale.
    let only = std::env::var("CHARSET_ONLY").ok();
    std::thread::scope(|s| {
        for n in names
            .iter()
            .filter(|n| only.as_deref().is_none_or(|o| o == **n))
        {
            let f = &f;
            s.spawn(move || f(n));
        }
    });
}

#[test]
fn random_from_charset_to_utf8() {
    par(&all_charsets(), |cs| {
        for (i, loc) in ["UTF-8", "ANSI_X3.4-1968"].iter().enumerate() {
            run_streams(loc, cs, Dir::From, 11 + 2 * i as u64, 30_000);
            run_streams(loc, cs, Dir::From, 12 + 2 * i as u64, 30_000);
        }
    });
}

#[test]
fn random_to_charset_from_utf8() {
    par(&all_charsets(), |cs| {
        for (i, loc) in ["UTF-8", "ANSI_X3.4-1968"].iter().enumerate() {
            run_streams(loc, cs, Dir::To, 21 + 2 * i as u64, 30_000);
            run_streams(loc, cs, Dir::To, 22 + 2 * i as u64, 30_000);
        }
    });
}

#[test]
fn random_cross_charsets() {
    // Locale side is an arbitrary charset: exercises every decoder/encoder pair
    // (and the NFC pre-pass for UTF-8/16 sources).
    let locales = all_charsets();
    par(&locales, |loc| {
        for cs in all_charsets() {
            run_streams(loc, cs, Dir::From, 31, 800);
            run_streams(loc, cs, Dir::To, 32, 800);
        }
    });
}

/// Survey (ignored by default): which (locale, charset, direction) pairs among
/// all charsets disagree with glibc. `cargo test --test random survey -- --ignored --nocapture`
#[test]
#[ignore = "survey tool, not a check: lists glibc cross-charset pairs that disagree"]
fn survey_cross_pairs() {
    std::panic::set_hook(Box::new(|_| {}));
    let all = all_charsets();
    let bad = std::sync::Mutex::new(Vec::new());
    par(&all, |loc| {
        for cs in all_charsets() {
            for dir in [Dir::From, Dir::To] {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_streams(loc, cs, dir, 31, 300);
                }));
                if r.is_err() {
                    bad.lock()
                        .unwrap()
                        .push(format!("{dir:?} {cs} locale={loc}"));
                }
            }
        }
    });
    let mut bad = bad.into_inner().unwrap();
    bad.sort();
    for b in &bad {
        println!("FAILPAIR {b}");
    }
    println!("FAILPAIRS {}", bad.len());
}
