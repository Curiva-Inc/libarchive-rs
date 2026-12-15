//! POSIX regular expressions with the semantics of glibc 2.39 `regcomp` / `regexec`.
//!
//! Pure safe Rust. `Regex::compile(pattern, cflags)` is `regcomp` (REG_BASIC = 0 is GNU-flavoured
//! BRE, `REG_EXTENDED` is ERE, plus `REG_ICASE`, `REG_NEWLINE`, `REG_NOSUB`);
//! `Regex::exec(text, nmatch, eflags)` is `regexec` (`REG_NOTBOL`, `REG_NOTEOL`);
//! `RegError::message` is `regerror`.
//!
//! The front end (token rules, parse tree, `{m,n}` expansion, node numbering) and the sub-match
//! selection (`set_regs`) are structural re-implementations of glibc's, so that the overall
//! match and every sub-match agree with glibc, not only with POSIX. Verified by the differential
//! tests in `tests/regex_table.rs and tests/regex_random.rs` against the system glibc.
//!
//! Locale: the C locale. DEVIATION: glibc in a UTF-8 locale treats multibyte characters as one
//! character (`.` and bracket expressions match a whole character, case folding is Unicode,
//! collation order follows the locale); here every byte is a character, ctype is ASCII and
//! ranges compare byte values.
//! DEVIATION: patterns with more than 4M parse-tree nodes, nested deeper than 1500 groups, or
//! back reference searches needing more than 20M states fail with REG_ESPACE / report no match.
//! DEVIATION: the pattern is cut at its first NUL byte (`regcomp` takes a C string).

#[allow(
    clippy::needless_range_loop,
    clippy::manual_memcpy,
    clippy::collapsible_match,
    clippy::needless_late_init
)] // structural port of glibc loops
#[path = "regex_exec.rs"]
mod exec;
#[allow(
    clippy::needless_range_loop,
    clippy::manual_memcpy,
    clippy::collapsible_match,
    clippy::needless_late_init
)] // structural port of glibc loops
#[path = "regex_parse.rs"]
mod parse;

pub const REG_BASIC: u32 = 0;
pub const REG_EXTENDED: u32 = 1;
pub const REG_ICASE: u32 = 2;
pub const REG_NEWLINE: u32 = 4;
pub const REG_NOSUB: u32 = 8;

pub const REG_NOTBOL: u32 = 1;
pub const REG_NOTEOL: u32 = 2;

pub const REG_NOERROR: u32 = 0;
pub const REG_NOMATCH: u32 = 1;
pub const REG_BADPAT: u32 = 2;
pub const REG_ECOLLATE: u32 = 3;
pub const REG_ECTYPE: u32 = 4;
pub const REG_EESCAPE: u32 = 5;
pub const REG_ESUBREG: u32 = 6;
pub const REG_EBRACK: u32 = 7;
pub const REG_EPAREN: u32 = 8;
pub const REG_EBRACE: u32 = 9;
pub const REG_BADBR: u32 = 10;
pub const REG_ERANGE: u32 = 11;
pub const REG_ESPACE: u32 = 12;
pub const REG_BADRPT: u32 = 13;
pub const REG_EEND: u32 = 14;
pub const REG_ESIZE: u32 = 15;
pub const REG_ERPAREN: u32 = 16;

/// `regerror` text for an error code.
pub fn regerror_message(code: u32) -> &'static str {
    match code {
        0 => "Success",
        1 => "No match",
        2 => "Invalid regular expression",
        3 => "Invalid collation character",
        4 => "Invalid character class name",
        5 => "Trailing backslash",
        6 => "Invalid back reference",
        7 => "Unmatched [, [^, [:, [., or [=",
        8 => "Unmatched ( or \\(",
        9 => "Unmatched \\{",
        10 => "Invalid content of \\{\\}",
        11 => "Invalid range end",
        12 => "Memory exhausted",
        13 => "Invalid preceding regular expression",
        14 => "Premature end of regular expression",
        15 => "Regular expression too big",
        16 => "Unmatched ) or \\)",
        _ => "Unknown error",
    }
}

/// A `regcomp` failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegError {
    code: u32,
}

impl RegError {
    /// The `REG_*` error code `regcomp` would return.
    pub fn code(&self) -> u32 {
        self.code
    }

    /// The exact glibc `regerror` text.
    pub fn message(&self) -> String {
        regerror_message(self.code).to_string()
    }
}

impl std::fmt::Display for RegError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(regerror_message(self.code))
    }
}

/// A compiled regular expression (`regex_t`).
pub struct Regex {
    nfa: parse::Nfa,
    flags: exec::Flags,
    no_sub: bool,
}

impl Regex {
    /// `regcomp(&re, pattern, cflags)`.
    // C: glibc posix/regcomp.c:regcomp
    pub fn compile(pattern: &[u8], cflags: u32) -> Result<Regex, RegError> {
        let end = pattern
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(pattern.len());
        let pattern = &pattern[..end];
        let icase = cflags & REG_ICASE != 0;
        let newline = cflags & REG_NEWLINE != 0;
        match parse::compile(pattern, cflags & REG_EXTENDED != 0, icase, newline) {
            Ok(nfa) => Ok(Regex {
                nfa,
                flags: exec::Flags { icase, newline },
                no_sub: cflags & REG_NOSUB != 0,
            }),
            Err(code) => Err(RegError {
                // POSIX does not distinguish an unmatched open-group from a close-group.
                code: if code == REG_ERPAREN {
                    REG_EPAREN
                } else {
                    code
                },
            }),
        }
    }

    /// `re_nsub`: the number of parenthesised sub-expressions.
    pub fn nsub(&self) -> usize {
        self.nfa.nsub
    }

    /// `regexec(&re, text, nmatch, pmatch, eflags)`: `None` is REG_NOMATCH. On a match the vector
    /// has `nmatch` entries (`(start, end)` byte offsets, `None` for an unset group); with
    /// REG_NOSUB it is empty.
    // C: glibc posix/regexec.c:regexec
    pub fn exec(
        &self,
        text: &[u8],
        nmatch: usize,
        eflags: u32,
    ) -> Option<Vec<Option<(usize, usize)>>> {
        let n = if self.no_sub { 0 } else { nmatch };
        exec::exec(&self.nfa, &self.flags, text, n, eflags)
    }
}
