//! `fnmatch(pattern, string, flags)` with flags `0` or `FNM_CASEFOLD`, as glibc does it in the
//! C locale (single-byte), including the `POSIXLY_CORRECT` quirk: bsdunzip's `main` sets that
//! variable, which makes glibc treat only `!` (not `^`) as the bracket negation.
//!
//! C: libc fnmatch (called from unzip/bsdunzip.c match_pattern)
// DEVIATION: multibyte locales are not honoured: every byte is one character.

const CHAR_CLASS_MAX_LENGTH: usize = 9;

fn fold(c: u8, casefold: bool) -> u8 {
    if casefold {
        c.to_ascii_lowercase()
    } else {
        c
    }
}

fn class_matches(name: &[u8], c: u8) -> Option<bool> {
    Some(match name {
        b"alpha" => c.is_ascii_alphabetic(),
        b"digit" => c.is_ascii_digit(),
        b"alnum" => c.is_ascii_alphanumeric(),
        b"upper" => c.is_ascii_uppercase(),
        b"lower" => c.is_ascii_lowercase(),
        b"space" => matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'),
        b"blank" => c == b' ' || c == b'\t',
        b"punct" => c.is_ascii_punctuation(),
        b"print" => (0x20..=0x7e).contains(&c),
        b"graph" => (0x21..=0x7e).contains(&c),
        b"cntrl" => c < 0x20 || c == 0x7f,
        b"xdigit" => c.is_ascii_hexdigit(),
        _ => return None,
    })
}

/// `fnmatch(pattern, string, casefold ? FNM_CASEFOLD : 0) == 0`.
pub fn fnmatch(pattern: &[u8], string: &[u8], casefold: bool) -> bool {
    matches(pattern, 0, string, 0, casefold)
}

fn at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

// The exclusive upper bound b'z' reproduces a glibc quirk (class names cannot contain 'z').
#[allow(clippy::almost_complete_range)]
/// `internal_fnmatch` (fnmatch_loop.c) for the flag set above.
fn matches(p: &[u8], mut pi: usize, n: &[u8], mut ni: usize, cf: bool) -> bool {
    loop {
        if pi >= p.len() {
            return ni >= n.len();
        }
        let mut c = fold(p[pi], cf);
        pi += 1;
        match c {
            b'?' => {
                if ni >= n.len() {
                    return false;
                }
                ni += 1;
            }
            b'\\' => {
                c = at(p, pi);
                pi += 1;
                if c == 0 {
                    return false;
                }
                c = fold(c, cf);
                if ni >= n.len() || fold(n[ni], cf) != c {
                    return false;
                }
                ni += 1;
            }
            b'*' => {
                // Collapse a run of '*' and '?'.
                loop {
                    c = at(p, pi);
                    pi += 1;
                    if c != b'?' && c != b'*' {
                        break;
                    }
                    if c == b'?' {
                        if ni >= n.len() {
                            return false;
                        }
                        ni += 1;
                    }
                }
                if c == 0 {
                    return true;
                }
                let c1 = if c == b'\\' { at(p, pi) } else { c };
                let c1 = fold(c1, cf);
                // Retry the rest of the pattern at every remaining position.
                pi -= 1;
                let mut k = ni;
                while k < n.len() {
                    if (c == b'[' || fold(n[k], cf) == c1) && matches(p, pi, n, k, cf) {
                        return true;
                    }
                    k += 1;
                }
                return false;
            }
            b'[' => {
                let p_init = pi;
                if ni >= n.len() {
                    return false;
                }
                let not = at(p, pi) == b'!';
                if not {
                    pi += 1;
                }
                let fn_ = fold(n[ni], cf);
                let mut c = at(p, pi);
                pi += 1;
                let mut matched = false;
                let mut literal = false;
                loop {
                    let mut go_normal = false;
                    let mut skip_eq = false;
                    if c == b'\\' {
                        if at(p, pi) == 0 {
                            return false;
                        }
                        c = fold(at(p, pi), cf);
                        pi += 1;
                        go_normal = true;
                    } else if c == b'[' && at(p, pi) == b':' {
                        let startp = pi;
                        let mut name = Vec::new();
                        let mut fallback = false;
                        loop {
                            if name.len() == CHAR_CLASS_MAX_LENGTH {
                                return false;
                            }
                            pi += 1;
                            let cc = at(p, pi);
                            if cc == b':' && at(p, pi + 1) == b']' {
                                pi += 2;
                                break;
                            }
                            if !(b'a'..b'z').contains(&cc) {
                                pi = startp;
                                c = b'[';
                                fallback = true;
                                break;
                            }
                            name.push(cc);
                        }
                        if fallback {
                            go_normal = true;
                        } else {
                            let Some(m) = class_matches(&name, n[ni]) else {
                                return false;
                            };
                            if m {
                                matched = true;
                                break;
                            }
                            c = at(p, pi);
                            pi += 1;
                        }
                    } else if c == b'[' && at(p, pi) == b'=' {
                        // Equivalence class: in the C locale a single character.
                        let startp = pi;
                        pi += 1;
                        let ec = at(p, pi);
                        if ec == 0 || at(p, pi + 1) != b'=' || at(p, pi + 2) != b']' {
                            pi = startp;
                            c = b'[';
                            go_normal = true;
                        } else {
                            pi += 3;
                            if ec == n[ni] {
                                matched = true;
                                break;
                            }
                            c = at(p, pi);
                            pi += 1;
                        }
                    } else if c == b'[' && at(p, pi) == b'.' {
                        // Collating symbol: only one-character names exist in the C locale.
                        pi += 1;
                        let start = pi;
                        loop {
                            if at(p, pi) == 0 {
                                return false;
                            }
                            if at(p, pi) == b'.' && at(p, pi + 1) == b']' {
                                break;
                            }
                            pi += 1;
                        }
                        if pi - start != 1 {
                            return false;
                        }
                        let ec = p[start];
                        pi += 2;
                        if ec == n[ni] {
                            matched = true;
                            break;
                        }
                        c = ec;
                        skip_eq = true;
                        go_normal = true;
                    } else if c == 0 {
                        // "[" without a closing "]": an ordinary character.
                        pi = p_init;
                        literal = true;
                        break;
                    } else {
                        c = fold(c, cf);
                        go_normal = true;
                    }
                    if go_normal {
                        let is_range =
                            at(p, pi) == b'-' && at(p, pi + 1) != 0 && at(p, pi + 1) != b']';
                        if !skip_eq && !is_range && c == fn_ {
                            matched = true;
                            break;
                        }
                        let cold = c;
                        c = at(p, pi);
                        pi += 1;
                        if c == b'-' && at(p, pi) != b']' {
                            let mut cend = at(p, pi);
                            pi += 1;
                            if cend == b'\\' {
                                cend = at(p, pi);
                                pi += 1;
                            }
                            if cend == 0 {
                                return false;
                            }
                            if cold <= fn_ && fn_ <= fold(cend, cf) {
                                matched = true;
                                break;
                            }
                            c = at(p, pi);
                            pi += 1;
                        }
                    }
                    if c == b']' {
                        break;
                    }
                }
                if literal {
                    if fold(n[ni], cf) != b'[' {
                        return false;
                    }
                    ni += 1;
                    continue;
                }
                if matched {
                    // Skip the rest of the [...] that already matched.
                    loop {
                        let c = at(p, pi);
                        pi += 1;
                        if c == b']' {
                            break;
                        }
                        if c == 0 {
                            return false;
                        }
                        if c == b'\\' {
                            if at(p, pi) == 0 {
                                return false;
                            }
                            pi += 1;
                        } else if c == b'[' && at(p, pi) == b':' {
                            let startp = pi;
                            let mut c1 = 0;
                            let mut cc;
                            loop {
                                pi += 1;
                                cc = at(p, pi);
                                c1 += 1;
                                if c1 == CHAR_CLASS_MAX_LENGTH {
                                    return false;
                                }
                                if cc == b':' && at(p, pi + 1) == b']' {
                                    break;
                                }
                                if !(b'a'..b'z').contains(&cc) {
                                    pi = startp;
                                    break;
                                }
                            }
                            if (b'a'..b'z').contains(&cc) {
                                pi += 2;
                            }
                        } else if c == b'[' && at(p, pi) == b'=' {
                            pi += 1;
                            if at(p, pi) == 0 {
                                return false;
                            }
                            pi += 1;
                            if at(p, pi) != b'=' || at(p, pi + 1) != b']' {
                                return false;
                            }
                            pi += 2;
                        } else if c == b'[' && at(p, pi) == b'.' {
                            pi += 1;
                            loop {
                                pi += 1;
                                let cc = at(p, pi);
                                if cc == 0 {
                                    return false;
                                }
                                if cc == b'.' && at(p, pi + 1) == b']' {
                                    break;
                                }
                            }
                            pi += 2;
                        }
                    }
                    if not {
                        return false;
                    }
                    ni += 1;
                } else {
                    if !not {
                        return false;
                    }
                    ni += 1;
                }
            }
            _ => {
                if ni >= n.len() || fold(n[ni], cf) != c {
                    return false;
                }
                ni += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fnmatch as rust_fnmatch;
    use std::ffi::CString;

    extern "C" {
        #[link_name = "fnmatch"]
        fn c_fnmatch(
            pattern: *const libc::c_char,
            string: *const libc::c_char,
            flags: libc::c_int,
        ) -> libc::c_int;
    }
    const FNM_CASEFOLD: libc::c_int = 1 << 4;

    fn libc_fnmatch(p: &[u8], s: &[u8], cf: bool) -> bool {
        let (p, s) = (CString::new(p).unwrap(), CString::new(s).unwrap());
        // SAFETY: both strings are valid NUL-terminated C strings.
        unsafe { c_fnmatch(p.as_ptr(), s.as_ptr(), if cf { FNM_CASEFOLD } else { 0 }) == 0 }
    }

    fn setup() {
        // SAFETY: tests of this module run single-threaded through one #[test].
        unsafe {
            libc::setenv(c"POSIXLY_CORRECT".as_ptr(), c"".as_ptr(), 1);
            libc::setlocale(libc::LC_ALL, c"C".as_ptr());
        }
    }

    #[test]
    fn table_against_libc() {
        setup();
        let pats: &[&[u8]] = &[
            b"*",
            b"*.txt",
            b"a*",
            b"a?c",
            b"[abc]",
            b"[!abc]",
            b"[^abc]",
            b"[a-c]x",
            b"[]]",
            b"[!]]",
            b"\\*",
            b"\\",
            b"[",
            b"[a",
            b"[[:alpha:]]",
            b"[[:digit:]]*",
            b"[[:foo:]]",
            b"[[:]",
            b"[[.a.]]",
            b"[[=a=]]",
            b"a/*",
            b"*/b",
            b"**",
            b"*?*",
            b"[a-]",
            b"[-a]",
            b"[a-\\]]",
            b"x[[:upper:]]",
            b"",
            b"?",
            b"dir/*",
            b"*/",
            b".*",
            b"[[:space:]]",
            b"[\\a]",
            b"[a\\",
            b"[!a-c]*",
        ];
        let strs: &[&[u8]] = &[
            b"",
            b"a",
            b"b",
            b"abc",
            b"a/b",
            b"dir/file.txt",
            b"x.txt",
            b".hidden",
            b"A",
            b"xA",
            b"x1",
            b"]",
            b"[",
            b"^",
            b"!",
            b"*",
            b"-",
            b"a/",
            b" ",
            b"\\",
            b"axc",
        ];
        for p in pats {
            for s in strs {
                for cf in [false, true] {
                    assert_eq!(
                        rust_fnmatch(p, s, cf),
                        libc_fnmatch(p, s, cf),
                        "pattern {:?} string {:?} casefold {}",
                        String::from_utf8_lossy(p),
                        String::from_utf8_lossy(s),
                        cf
                    );
                }
            }
        }
    }

    #[test]
    fn fuzz_against_libc() {
        setup();
        let pa: &[&[u8]] = &[
            b"a", b"b", b"A", b"B", b"/", b".", b"*", b"?", b"[", b"]", b"!", b"^", b"\\", b"-",
            b":", b"=", b"[:", b":]", b"[=", b"=]", b"[.", b".]", b"alpha", b"upper", b"digit",
            b"x", b"1",
        ];
        let sa: &[&[u8]] = &[
            b"a", b"b", b"A", b"B", b"/", b".", b"x", b"1", b"]", b"-", b"!", b"^",
        ];
        let mut seed = 0x9e3779b97f4a7c15u64;
        let mut rnd = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        for _ in 0..300_000 {
            let mut p = Vec::new();
            for _ in 0..rnd(8) {
                p.extend_from_slice(pa[rnd(pa.len())]);
            }
            let mut s = Vec::new();
            for _ in 0..rnd(5) {
                s.extend_from_slice(sa[rnd(sa.len())]);
            }
            let cf = rnd(2) == 1;
            assert_eq!(
                rust_fnmatch(&p, &s, cf),
                libc_fnmatch(&p, &s, cf),
                "pattern {:?} string {:?} casefold {}",
                String::from_utf8_lossy(&p),
                String::from_utf8_lossy(&s),
                cf
            );
        }
    }
}
