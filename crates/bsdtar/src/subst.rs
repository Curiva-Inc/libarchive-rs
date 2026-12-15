//! `-s` substitution rules. C: libarchive/tar/subst.c.
//!
//! Strings are C strings in the original: every input is cut at its first NUL byte, and every
//! intermediate string is NUL free, so `Vec<u8>` / `&[u8]` model them exactly.
// The bsdtar main seat calls these entry points; until it does the module is unused.
#![allow(dead_code)]

use libarchive_fe::lafe_errc;
use libarchive_fe::regex::{Regex, REG_BASIC};
use std::io::Write;

/// C: subst.c:30 `struct subst_rule`.
struct SubstRule {
    re: Regex,
    result: Vec<u8>,
    global: bool,
    print: bool,
    regular: bool,
    symlink: bool,
    hardlink: bool,
    from_begin: bool,
}

/// C: subst.c:37 `struct substitution` (the list of `-s` rules). `Bsdtar` holds an
/// `Option<Substitution>`.
#[derive(Default)]
pub struct Substitution {
    rules: Vec<SubstRule>,
}

/// The bytes of `s` before its first NUL (C string view).
fn cstr(s: &[u8]) -> &[u8] {
    match s.iter().position(|&b| b == 0) {
        Some(n) => &s[..n],
        None => s,
    }
}

// C: subst.c:41 init_substitution
fn init_substitution(subst: &mut Option<Substitution>) {
    *subst = Some(Substitution { rules: Vec::new() });
}

/// `add_substitution(bsdtar, rule_text)`: parse `<d>pattern<d>replacement<d>[gHhRrSsp]` and append
/// the rule; exits through `lafe_errc!` with the C messages on a bad rule.
// C: subst.c:52 add_substitution
pub fn add_substitution(subst: &mut Option<Substitution>, rule_text: &[u8]) {
    if subst.is_none() {
        init_substitution(subst);
    }
    let subst = subst.as_mut().unwrap();

    let rule_text = cstr(rule_text);
    if rule_text.is_empty() {
        lafe_errc!(1, 0, "Empty replacement string");
    }
    let delim = rule_text[0];
    let end_pattern = match rule_text[1..].iter().position(|&b| b == delim) {
        Some(n) => 1 + n,
        None => lafe_errc!(1, 0, "Invalid replacement string"),
    };

    let pattern = &rule_text[1..end_pattern];
    let re = match Regex::compile(pattern, REG_BASIC) {
        Ok(re) => re,
        Err(e) => {
            // C: `char buf[80]; regerror(r, &rule->re, buf, sizeof(buf))` truncates to 79 bytes.
            let mut msg = e.message().into_bytes();
            msg.truncate(79);
            lafe_errc!(
                1,
                0,
                "Invalid regular expression: {}",
                String::from_utf8_lossy(&msg)
            )
        }
    };

    let start_subst = end_pattern + 1;
    let end_subst = match rule_text[start_subst..].iter().position(|&b| b == delim) {
        Some(n) => start_subst + n,
        None => lafe_errc!(1, 0, "Invalid replacement string"),
    };
    let result = rule_text[start_subst..end_subst].to_vec();

    // Defaults
    let mut rule = SubstRule {
        re,
        result,
        global: false,     // Don't do multiple replacements.
        print: false,      // Don't print.
        regular: true,     // Rewrite regular filenames.
        symlink: true,     // Rewrite symlink targets.
        hardlink: true,    // Rewrite hardlink targets.
        from_begin: false, // Don't match from start.
    };

    for &flag in &rule_text[end_subst + 1..] {
        match flag {
            b'b' | b'B' => rule.from_begin = true,
            b'g' | b'G' => rule.global = true,
            b'h' => rule.hardlink = true,
            b'H' => rule.hardlink = false,
            b'p' | b'P' => rule.print = true,
            b'r' => rule.regular = true,
            b'R' => rule.regular = false,
            b's' => rule.symlink = true,
            b'S' => rule.symlink = false,
            _ => lafe_errc!(
                1,
                0,
                "Invalid replacement flag {}",
                String::from_utf8_lossy(&[flag])
            ),
        }
    }
    subst.rules.push(rule);
}

/// `apply_substitution(bsdtar, name, &result, symlink_target, hardlink_target)`: returns the C
/// return value (0 = no rule matched, 1 = replaced, -1 = invalid) and the new name when set.
// C: subst.c:198 apply_substitution
// DEVIATION: where the C reads past the terminating NUL (a zero-length match at the very end of
// the name leaves `name` one byte beyond it; a replacement ending in a lone backslash steps the
// scan index beyond the terminator) the C result depends on whatever bytes follow the string in
// memory. Here the bytes beyond the end are taken to be empty.
pub fn apply_substitution(
    subst: &Option<Substitution>,
    name: &[u8],
    symlink_target: bool,
    hardlink_target: bool,
) -> (i32, Option<Vec<u8>>) {
    let subst = match subst {
        None => return (0, None),
        Some(s) => s,
    };
    let path = cstr(name);
    // `name` in the C is a pointer that moves through either the caller's string or `buffer`;
    // here it is the offset `off` into `cur`.
    let mut cur: Vec<u8> = path.to_vec();
    let mut off: usize = 0;
    let mut result: Option<Vec<u8>> = None;
    let mut got_match = false;
    let mut print_match = false;

    for rule in &subst.rules {
        if symlink_target {
            if !rule.symlink {
                continue;
            }
        } else if hardlink_target {
            if !rule.hardlink {
                continue;
            }
        } else if !rule.regular {
            // Regular filename.
            continue;
        }

        if rule.from_begin {
            if let Some(res) = result.as_mut() {
                // realloc_strcat(result, name); buffer = copy of *result; name = buffer;
                // (*result)[0] = 0;
                res.extend_from_slice(cur.get(off..).unwrap_or(&[]));
                cur = std::mem::take(res);
                off = 0;
            }
        }

        loop {
            let name = cur.get(off..).unwrap_or(&[]);
            let is_end = name.is_empty();
            let matches = match rule.re.exec(name, 10, 0) {
                None => break,
                Some(m) => m,
            };

            got_match = true;
            print_match |= rule.print;
            let res = result.get_or_insert_with(Vec::new);
            let (so0, eo0) = matches[0].expect("regexec succeeded without overall match");
            res.extend_from_slice(&name[..so0]);

            let r = &rule.result;
            let mut i = 0usize;
            let mut j = 0usize;
            while i < r.len() {
                if r[i] == b'~' {
                    res.extend_from_slice(&r[j..i]);
                    res.extend_from_slice(&name[so0..eo0]);
                    j = i + 1;
                    i += 1;
                    continue;
                }
                if r[i] != b'\\' {
                    i += 1;
                    continue;
                }

                i += 1;
                // A trailing lone backslash: the C reads the terminator here and then steps the
                // index beyond it (see DEVIATION above); stop scanning instead.
                let c = match r.get(i) {
                    Some(&c) => c,
                    None => break,
                };
                match c {
                    b'~' | b'\\' => {
                        res.extend_from_slice(&r[j..i - 1]);
                        j = i;
                    }
                    b'1'..=b'9' => {
                        res.extend_from_slice(&r[j..i - 1]);
                        let n = (c - b'0') as usize;
                        if n > rule.re.nsub() {
                            return (-1, None);
                        }
                        if let Some(Some((so, eo))) = matches.get(n) {
                            res.extend_from_slice(&name[*so..*eo]);
                        }
                        j = i + 1;
                    }
                    _ => {
                        // Just continue;
                    }
                }
                i += 1;
            }

            res.extend_from_slice(r.get(j..).unwrap_or(&[]));
            if eo0 > 0 {
                off += eo0;
            } else {
                // We skip a character because the match is 0-length
                // so we need to add it to the output
                if let Some(&ch) = name.first() {
                    res.push(ch);
                }
                off += 1;
            }
            // Testing one step after because sed et al. run 0-length patterns a last time on
            // the empty string at the end.
            if !(rule.global && !is_end) {
                break;
            }
        }
    }

    if got_match {
        let res = result.get_or_insert_with(Vec::new);
        res.extend_from_slice(cur.get(off..).unwrap_or(&[]));
    }

    if print_match {
        let mut e = std::io::stderr().lock();
        let _ = e.write_all(path);
        let _ = e.write_all(b" >> ");
        let _ = e.write_all(result.as_deref().unwrap_or(&[]));
        let _ = e.write_all(b"\n");
    }

    (i32::from(got_match), result)
}

/// `cleanup_substitution`: dropping the `Option<Substitution>` is enough; kept for symmetry.
// C: subst.c:317 cleanup_substitution
pub fn cleanup_substitution(subst: &mut Option<Substitution>) {
    *subst = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (mode, rules, input name, C return value, C result). Mode 'r' is a regular file name, 's'
    /// a symlink target, 'h' a hardlink target. The expectations were obtained by running the
    /// original `tar/subst.c` (compiled unchanged under AddressSanitizer with a stub `bsdtar`
    /// struct) on exactly these inputs.
    #[allow(clippy::type_complexity)]
    const CASES: &[(char, &[&str], &str, i32, Option<&str>)] = &[
        ('r', &[r#",a,b,"#], r#"banana"#, 1, Some(r#"bbnana"#)),
        ('r', &[r#",a,b,g"#], r#"banana"#, 1, Some(r#"bbnbnb"#)),
        ('r', &[r#",a,b,G"#], r#"banana"#, 1, Some(r#"bbnbnb"#)),
        ('r', &[r#",z,b,"#], r#"banana"#, 0, None),
        ('r', &[r#",z,b,g"#], r#"banana"#, 0, None),
        ('r', &[r#"/a/b/"#], r#"banana"#, 1, Some(r#"bbnana"#)),
        (
            'r',
            &[r#"|/usr|/opt|"#],
            r#"/usr/bin/x"#,
            1,
            Some(r#"/opt/bin/x"#),
        ),
        ('r', &[r#"#/#::#g"#], r#"a/b/c/d"#, 1, Some(r#"a::b::c::d"#)),
        (
            'r',
            &[r#",^,pre-,"#],
            r#"file.txt"#,
            1,
            Some(r#"pre-file.txt"#),
        ),
        (
            'r',
            &[r#",$,.bak,"#],
            r#"file.txt"#,
            1,
            Some(r#"file.txt.bak"#),
        ),
        (
            'r',
            &[r#",^,pre-,g"#],
            r#"file.txt"#,
            1,
            Some(r#"pre-fpre-ipre-lpre-epre-.pre-tpre-xpre-tpre-"#),
        ),
        (
            'r',
            &[r#",$,.bak,g"#],
            r#"file.txt"#,
            1,
            Some(r#"file.txt.bak.bak"#),
        ),
        (
            'r',
            &[r#",\(.*\)\.txt,\1.md,"#],
            r#"file.txt"#,
            1,
            Some(r#"file.md"#),
        ),
        (
            'r',
            &[r#",\(.*\)/\(.*\),\2/\1,"#],
            r#"dir/file"#,
            1,
            Some(r#"file/dir"#),
        ),
        (
            'r',
            &[r#",\(a\)\(b\)\(c\),\3\2\1,"#],
            r#"xabcx"#,
            1,
            Some(r#"xcbax"#),
        ),
        (
            'r',
            &[r#",\(a\)\(b\)\(c\)\(d\)\(e\)\(f\)\(g\)\(h\)\(i\),\9\8\7\6\5\4\3\2\1,"#],
            r#"abcdefghi"#,
            1,
            Some(r#"ihgfedcba"#),
        ),
        ('r', &[r#",a,\1,"#], r#"banana"#, -1, None),
        ('r', &[r#",\(a\),\2,"#], r#"banana"#, -1, None),
        ('r', &[r#",\(a\),\1\2,"#], r#"banana"#, -1, None),
        ('r', &[r#",an,[~],"#], r#"banana"#, 1, Some(r#"b[an]ana"#)),
        (
            'r',
            &[r#",an,[~][~],g"#],
            r#"banana"#,
            1,
            Some(r#"b[an][an][an][an]a"#),
        ),
        ('r', &[r#",an,\~,"#], r#"banana"#, 1, Some(r#"b~ana"#)),
        ('r', &[r#",an,\\,"#], r#"banana"#, 1, Some(r#"b\ana"#)),
        ('r', &[r#",an,a\\b,"#], r#"banana"#, 1, Some(r#"ba\bana"#)),
        (
            'r',
            &[r#",an,a\~b~c,"#],
            r#"banana"#,
            1,
            Some(r#"ba~bancana"#),
        ),
        ('r', &[r#",an,\q,"#], r#"banana"#, 1, Some(r#"b\qana"#)),
        ('r', &[r#",an,x\qy,"#], r#"banana"#, 1, Some(r#"bx\qyana"#)),
        ('r', &[r#",a*,-,"#], r#"baaac"#, 1, Some(r#"-baaac"#)),
        ('r', &[r#",a*,-,g"#], r#"baaac"#, 1, Some(r#"-b--c-"#)),
        ('r', &[r#",x*,-,"#], r#"abc"#, 1, Some(r#"-abc"#)),
        ('r', &[r#",x*,-,g"#], r#"abc"#, 1, Some(r#"-a-b-c-"#)),
        ('r', &[r#",x*,-,g"#], r#""#, 1, Some(r#"-"#)),
        ('r', &[r#",x*,-,"#], r#""#, 1, Some(r#"-"#)),
        ('r', &[r#",^,-,g"#], r#"abc"#, 1, Some(r#"-a-b-c-"#)),
        ('r', &[r#",$,-,g"#], r#"abc"#, 1, Some(r#"abc--"#)),
        ('r', &[r#",b*,-,g"#], r#"abbbc"#, 1, Some(r#"-a--c-"#)),
        (
            'r',
            &[r#",b*,[~],g"#],
            r#"abbbc"#,
            1,
            Some(r#"[]a[bbb][]c[]"#),
        ),
        (
            'r',
            &[r#",\(b*\),<\1>,g"#],
            r#"abbbc"#,
            1,
            Some(r#"<>a<bbb><>c<>"#),
        ),
        ('r', &[r#",a,b,"#, r#",b,c,"#], r#"aaa"#, 1, Some(r#"baa"#)),
        ('r', &[r#",a,b,g"#, r#",b,c,"#], r#"aaa"#, 1, Some(r#"bbb"#)),
        ('r', &[r#",a,b,"#, r#",b,c,g"#], r#"aaa"#, 1, Some(r#"baa"#)),
        (
            'r',
            &[r#",a,b,"#, r#",b,c,"#, r#",c,d,"#],
            r#"aaa"#,
            1,
            Some(r#"baa"#),
        ),
        (
            'r',
            &[r#",a,b,g"#, r#",b,c,g"#, r#",c,d,g"#],
            r#"aaa"#,
            1,
            Some(r#"bbb"#),
        ),
        ('r', &[r#",a,b,"#, r#",z,c,"#], r#"aaa"#, 1, Some(r#"baa"#)),
        ('r', &[r#",z,b,"#, r#",a,c,"#], r#"aaa"#, 1, Some(r#"caa"#)),
        ('r', &[r#",a,b,"#, r#",^,X,"#], r#"aaa"#, 1, Some(r#"bXaa"#)),
        (
            'r',
            &[r#",a,b,"#, r#",^,X,b"#],
            r#"aaa"#,
            1,
            Some(r#"Xbaa"#),
        ),
        (
            'r',
            &[r#",a,b,"#, r#",^,X,B"#],
            r#"aaa"#,
            1,
            Some(r#"Xbaa"#),
        ),
        (
            'r',
            &[r#",a,b,g"#, r#",^,X,b"#],
            r#"aaa"#,
            1,
            Some(r#"Xbbb"#),
        ),
        (
            'r',
            &[r#",^a,x,"#, r#",^a,y,"#],
            r#"aaa"#,
            1,
            Some(r#"xya"#),
        ),
        (
            'r',
            &[r#",^a,x,"#, r#",^a,y,b"#],
            r#"aaa"#,
            1,
            Some(r#"xaa"#),
        ),
        (
            'r',
            &[r#",a,xy,"#, r#",y,z,b"#],
            r#"cab"#,
            1,
            Some(r#"cxzb"#),
        ),
        ('r', &[r#",a,x,R"#], r#"aaa"#, 0, None),
        ('r', &[r#",a,x,r"#], r#"aaa"#, 1, Some(r#"xaa"#)),
        ('s', &[r#",a,x,S"#], r#"aaa"#, 0, None),
        ('s', &[r#",a,x,s"#], r#"aaa"#, 1, Some(r#"xaa"#)),
        ('s', &[r#",a,x,"#], r#"aaa"#, 1, Some(r#"xaa"#)),
        ('s', &[r#",a,x,R"#], r#"aaa"#, 1, Some(r#"xaa"#)),
        ('h', &[r#",a,x,H"#], r#"aaa"#, 0, None),
        ('h', &[r#",a,x,h"#], r#"aaa"#, 1, Some(r#"xaa"#)),
        ('h', &[r#",a,x,"#], r#"aaa"#, 1, Some(r#"xaa"#)),
        ('h', &[r#",a,x,S"#], r#"aaa"#, 1, Some(r#"xaa"#)),
        ('r', &[r#",a,x,H"#], r#"aaa"#, 1, Some(r#"xaa"#)),
        ('r', &[r#",a,x,S"#], r#"aaa"#, 1, Some(r#"xaa"#)),
        ('r', &[r#",a,x,HS"#], r#"aaa"#, 1, Some(r#"xaa"#)),
        ('s', &[r#",a,x,HR"#], r#"aaa"#, 1, Some(r#"xaa"#)),
        ('h', &[r#",a,x,SR"#], r#"aaa"#, 1, Some(r#"xaa"#)),
        (
            'h',
            &[r#",a,x,HSR"#, r#",a,y,"#],
            r#"aaa"#,
            1,
            Some(r#"yaa"#),
        ),
        ('r', &[r#",a,x,gp"#], r#"aaa"#, 1, Some(r#"xxx"#)),
        ('r', &[r#",a,x,P"#], r#"aaa"#, 1, Some(r#"xaa"#)),
        ('r', &[r#",a,x,gPb"#], r#"aaa"#, 1, Some(r#"xxx"#)),
        ('r', &[r#",.,x,"#], r#"abc"#, 1, Some(r#"xbc"#)),
        ('r', &[r#",.,x,g"#], r#"abc"#, 1, Some(r#"xxx"#)),
        ('r', &[r#",..,x,g"#], r#"abcde"#, 1, Some(r#"xxe"#)),
        (
            'r',
            &[r#",[a-c]*,<~>,g"#],
            r#"abcxabc"#,
            1,
            Some(r#"<abc><>x<abc><>"#),
        ),
        (
            'r',
            &[r#"|[[:digit:]]\{1,\}|#|g"#],
            r#"a1b22c333"#,
            1,
            Some(r#"a#b#c#"#),
        ),
        (
            'r',
            &[r#",\([^/]*\)/,\1-,g"#],
            r#"a/b/c"#,
            1,
            Some(r#"a-b-c"#),
        ),
        (
            'r',
            &[r#",\(.\)\1,<\1>,g"#],
            r#"aabbcd"#,
            1,
            Some(r#"<a><b>cd"#),
        ),
        ('r', &[r#",a\|b,X,g"#], r#"abcab"#, 1, Some(r#"XXcXX"#)),
        ('r', &[r#",a\+,X,g"#], r#"caaab"#, 1, Some(r#"cXb"#)),
        ('r', &[r#",a\?,X,g"#], r#"cab"#, 1, Some(r#"XcXXbX"#)),
        ('r', &[r#",\<a,X,g"#], r#"a ab ba"#, 1, Some(r#"X Xb ba"#)),
        ('r', &[r#",a\>,X,g"#], r#"a ab ba"#, 1, Some(r#"X ab bX"#)),
        ('r', &[r#",\bb,X,g"#], r#"b ab ba"#, 1, Some(r#"X ab Xa"#)),
        (
            'r',
            &[r#",\w\+,<~>,g"#],
            r#"foo bar"#,
            1,
            Some(r#"<foo> <bar>"#),
        ),
        ('r', &[r#",a,,g"#], r#"banana"#, 1, Some(r#"bnn"#)),
        ('r', &[r#",a,,"#], r#"banana"#, 1, Some(r#"bnana"#)),
        ('r', &[r#",banana,,"#], r#"banana"#, 1, Some(r#""#)),
        ('r', &[r#",,x,"#], r#"abc"#, 1, Some(r#"xabc"#)),
        ('r', &[r#",,x,g"#], r#"abc"#, 1, Some(r#"xaxbxcx"#)),
        ('r', &[r#"xaxbx"#], r#"banana"#, 1, Some(r#"bbnana"#)),
        ('r', &[r#"xaxbxg"#], r#"banana"#, 1, Some(r#"bbnbnb"#)),
        (
            'r',
            &[r#",a,b,g"#],
            r#"/usr/lib/a/a"#,
            1,
            Some(r#"/usr/lib/b/b"#),
        ),
        ('r', &[r#",/,\\,g"#], r#"a/b"#, 1, Some(r#"a\b"#)),
        ('r', &[r#",\\,/,g"#], r#"a\b"#, 1, Some(r#"a/b"#)),
        ('r', &[r#",~,t,g"#], r#"a~b"#, 1, Some(r#"atb"#)),
        ('r', &[r#",a,~~,g"#], r#"banana"#, 1, Some(r#"baanaanaa"#)),
        (
            'r',
            &[r#",\(a\)n,\1\1,g"#],
            r#"banana"#,
            1,
            Some(r#"baaaaa"#),
        ),
        (
            'r',
            &[r#",\(x\)*a,[\1],g"#],
            r#"banana"#,
            1,
            Some(r#"b[]n[]n[]"#),
        ),
        (
            'r',
            &[r#"|\(x\)\{0,1\}a|[\1]|g"#],
            r#"xaba"#,
            1,
            Some(r#"[x]b[]"#),
        ),
    ];

    fn run(mode: char, rules: &[&str], name: &str) -> (i32, Option<Vec<u8>>) {
        let mut s = None;
        for r in rules {
            add_substitution(&mut s, r.as_bytes());
        }
        apply_substitution(&s, name.as_bytes(), mode == 's', mode == 'h')
    }

    #[test]
    fn table_matches_c() {
        assert!(CASES.len() >= 60);
        for (mode, rules, name, ret, exp) in CASES {
            let (r, got) = run(*mode, rules, name);
            assert_eq!(
                (r, got.as_deref()),
                (*ret, exp.map(str::as_bytes)),
                "mode {mode} rules {rules:?} name {name:?}"
            );
        }
    }

    #[test]
    fn no_rules_returns_zero() {
        assert_eq!(apply_substitution(&None, b"abc", false, false), (0, None));
        let mut s = None;
        add_substitution(&mut s, b",a,b,");
        cleanup_substitution(&mut s);
        assert_eq!(apply_substitution(&s, b"abc", false, false), (0, None));
    }

    #[test]
    fn input_is_cut_at_nul() {
        let mut s = None;
        add_substitution(&mut s, b",a,b,g\0ignored");
        assert_eq!(
            apply_substitution(&s, b"aaa\0aaa", false, false),
            (1, Some(b"bbb".to_vec()))
        );
    }

    // The error paths exit the process, so each runs in a child copy of this test binary.
    fn child_rule(env: &str) -> Option<String> {
        std::env::var(env).ok()
    }

    #[test]
    fn child_add_rule() {
        if let Some(rule) = child_rule("SUBST_TEST_RULE") {
            let mut s = None;
            add_substitution(&mut s, rule.as_bytes());
            std::process::exit(0);
        }
    }

    fn error_of(rule: &str) -> (Option<i32>, String) {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args([
                "--exact",
                "subst::tests::child_add_rule",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("SUBST_TEST_RULE", rule)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        (
            out.status.code(),
            err.lines()
                .find(|l| l.contains(": "))
                .unwrap_or("")
                .to_string(),
        )
    }

    #[test]
    fn error_messages_and_exit_status() {
        let cases: &[(&str, &str)] = &[
            ("", "Empty replacement string"),
            ("x", "Invalid replacement string"),
            (",a", "Invalid replacement string"),
            (",a,b", "Invalid replacement string"),
            (",\\(a,b,", "Invalid regular expression: Unmatched ( or \\("),
            (",a\\,b,", "Invalid regular expression: Trailing backslash"),
            (
                ",[a,b,",
                "Invalid regular expression: Unmatched [, [^, [:, [., or [=",
            ),
            (",a,b,gz", "Invalid replacement flag z"),
            (",a,b,Q", "Invalid replacement flag Q"),
        ];
        for (rule, msg) in cases {
            let (code, line) = error_of(rule);
            assert_eq!(code, Some(1), "rule {rule:?}");
            assert!(
                line.ends_with(msg),
                "rule {rule:?}: got {line:?}, want suffix {msg:?}"
            );
        }
        assert_eq!(error_of(",a,b,g").0, Some(0));
    }

    /// Differential run against a file of results produced by the C `subst.c` (lines of
    /// `mode TAB rules(joined by 0x01) TAB name TAB retval TAB result`; `ERR` marks rules the C
    /// rejects). Set `SUBST_DIFF_FILE` to run it.
    #[test]
    #[ignore = "needs SUBST_DIFF_FILE (output of a C subst.c driver)"]
    fn differential_against_c_file() {
        let path = std::env::var("SUBST_DIFF_FILE").expect("SUBST_DIFF_FILE");
        let data = std::fs::read(path).unwrap();
        let mut n = 0;
        for line in data.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let f: Vec<&[u8]> = line.split(|&b| b == b'\t').collect();
            if f[3] == b"ERR" {
                continue;
            }
            let mut s = None;
            for r in f[1].split(|&b| b == 1) {
                add_substitution(&mut s, r);
            }
            let mode = f[0][0];
            let (ret, got) = apply_substitution(&s, f[2], mode == b's', mode == b'h');
            let want_ret: i32 = std::str::from_utf8(f[3]).unwrap().parse().unwrap();
            let want = if f[4] == b"(null)" {
                None
            } else {
                Some(f[4].to_vec())
            };
            assert_eq!(
                (ret, got),
                (want_ret, want),
                "mode {} rules {:?} name {:?}",
                mode as char,
                String::from_utf8_lossy(f[1]),
                String::from_utf8_lossy(f[2])
            );
            n += 1;
        }
        eprintln!("differential: {n} cases agree");
    }
}
