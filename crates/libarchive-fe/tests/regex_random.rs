//! Differential test of the regex engine against glibc: fixed-seed random patterns and texts.
mod regex_support;
use regex_support::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const TOKENS: &[&str] = &[
    "a",
    "a",
    "a",
    "b",
    "b",
    "A",
    "c",
    ".",
    ".",
    "*",
    "*",
    "\\(",
    "\\)",
    "(",
    ")",
    "\\{",
    "\\}",
    "{",
    "}",
    "1",
    "2",
    ",",
    "[",
    "]",
    "^",
    "$",
    "-",
    "|",
    "\\|",
    "+",
    "?",
    "\\+",
    "\\?",
    "\\1",
    "\\2",
    "\\b",
    "\\B",
    "\\<",
    "\\>",
    "\\w",
    "\\W",
    "\\s",
    "\\S",
    "[:alpha:]",
    "[a-b]",
    "[^a]",
    "[ab]",
    "\\",
    "\n",
    " ",
    "_",
    "\\(",
    "\\)",
    "(",
    ")",
    "a*",
    "b*",
    "a+",
    "(a|b)",
    "\\(a\\|b\\)",
    "a{1,2}",
    "a\\{1,2\\}",
    "\\`",
    "\\'",
];

const TEXT: &[&str] = &[
    "a", "a", "a", "b", "b", "A", "B", " ", "_", "-", "1", "\n", "c", "ab", "ba",
];

/// Back reference / group / bracket / interval heavy token set.
const TOKENS2: &[&str] = &[
    "a",
    "b",
    "a",
    "b",
    "c",
    "\\(",
    "\\)",
    "(",
    ")",
    "\\1",
    "\\2",
    "\\1",
    "*",
    "*",
    "\\+",
    "+",
    "\\?",
    "?",
    "\\|",
    "|",
    ".",
    "\\{1,2\\}",
    "{2}",
    "{0,1}",
    "\\{2\\}",
    "[ab]",
    "[^b]",
    "[[:alpha:]]",
    "[[=a=]]",
    "[[.b.]]",
    "[a-c]",
    "[]a]",
    "^",
    "$",
    "\\(a\\)",
    "\\(b*\\)",
    "(a*)",
    "(a|b)",
    "\\(a\\|b\\)",
    "\\{",
    "\\}",
    "{",
    "}",
    ",",
    "-",
    "]",
    "[",
    "\\(\\)",
    "()",
];

fn gen_pattern_with(r: &mut Rng, tokens: &[&str], maxn: usize) -> String {
    let n = 1 + r.below(maxn);
    let mut s = String::new();
    for _ in 0..n {
        s.push_str(tokens[r.below(tokens.len())]);
    }
    s
}

fn gen_pattern(r: &mut Rng) -> String {
    gen_pattern_with(r, TOKENS, 9)
}

fn gen_text(r: &mut Rng) -> String {
    let n = r.below(9);
    let mut s = String::new();
    for _ in 0..n {
        s.push_str(TEXT[r.below(TEXT.len())]);
    }
    s
}

/// Documented skip list: exact (pattern, text) inputs, all in the back-reference generator
/// (`random_groups_backrefs_brackets_match_glibc`), where glibc's sub-match bookkeeping for
/// back references is inconsistent with its own matcher:
/// - `(a*)*\1(a|b)` on "aca \n" (ERE): glibc matches (0,1) but loses group 2, although the
///   `(a|b)` alternative that produced the match end must have been taken.
/// - `[[.b.]](){2}[a-c]?\1()` on the two texts below (ERE|NEWLINE): glibc reports no match where
///   an obvious one exists (an empty group duplicated by `{2}` and then back-referenced).
///
/// This is the full set of disagreements over the fixed-seed back-reference run; the first
/// (metacharacter) generator has none.
const SKIP: &[(&str, &str)] = &[
    ("(a*)*\\1(a|b)", "aca \n"),
    ("[[.b.]](){2}[a-c]?\\1()", "c\nA_aabba"),
    ("[[.b.]](){2}[a-c]?\\1()", "abBba_1Aa"),
];

fn run(seed: u64, count: usize, second: bool) -> (usize, usize, Vec<String>) {
    let mut r = Rng(seed);
    let mut bad = Vec::new();
    let mut valid = 0usize;
    for _ in 0..count {
        let pat = if second {
            gen_pattern_with(&mut r, TOKENS2, 10)
        } else {
            gen_pattern(&mut r)
        };
        let mode = MODES[r.below(MODES.len())];
        let ef = if r.below(5) == 0 {
            EFLAGS[r.below(4)]
        } else {
            0
        };
        let ntext = 1 + r.below(3);
        if c_compile(pat.as_bytes(), mode).is_ok() {
            valid += 1;
        }
        for _ in 0..ntext {
            let text = gen_text(&mut r);
            if SKIP.iter().any(|(p, t)| *p == pat && *t == text) {
                continue;
            }
            if let Err(e) = compare(pat.as_bytes(), mode, text.as_bytes(), ef) {
                bad.push(format!("[{}] {}", flag_names(mode), e));
            }
        }
    }
    (count, valid, bad)
}

#[test]
fn random_matches_glibc() {
    // Exploration knobs (the committed defaults are the fixed seed and 120000 cases).
    let seed = std::env::var("RE_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x5eed_1234_abcd_0001u64);
    let count = std::env::var("RE_COUNT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(120_000usize);
    let (n, valid, bad) = run(seed, count, false);
    eprintln!(
        "random: {} patterns ({} compile in glibc), {} mismatches",
        n,
        valid,
        bad.len()
    );
    for b in bad.iter().take(40) {
        eprintln!("{}", b);
    }
    assert!(n >= 100_000 || std::env::var("RE_COUNT").is_ok());
    assert!(bad.is_empty(), "{} mismatches", bad.len());
}

#[test]
fn random_groups_backrefs_brackets_match_glibc() {
    let seed = std::env::var("RE_SEED2")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0xbac0_0000_5eed_0002u64);
    let count = std::env::var("RE_COUNT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000usize);
    let (n, valid, bad) = run(seed, count, true);
    eprintln!(
        "random2: {} patterns ({} compile in glibc), {} mismatches",
        n,
        valid,
        bad.len()
    );
    for b in bad.iter().take(40) {
        eprintln!("{}", b);
    }
    assert!(bad.is_empty(), "{} mismatches", bad.len());
}
