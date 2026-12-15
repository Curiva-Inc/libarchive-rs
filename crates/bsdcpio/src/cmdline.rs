//! The option parser of bsdcpio (a private getopt with `-W` and unambiguous long-option
//! abbreviations) and the `-R` owner specification parser.
//!
//! C: cpio/cmdline.c

use crate::cpio::*;
use crate::sys;
use libarchive_fe::{lafe_warnc, lossy};

/// C: cpio/cmdline.c:46
const SHORT_OPTIONS: &[u8] = b"067AaBC:cdE:F:f:H:hI:iJjLlmnO:opR:rtuVvW:yZz";

/// One row of `cpio_longopts`.
struct LongOpt {
    name: &'static str,
    /// True if this option requires an argument.
    required: bool,
    /// Equivalent short option.
    equivalent: i32,
}

const fn lo(name: &'static str, required: bool, equivalent: i32) -> LongOpt {
    LongOpt {
        name,
        required,
        equivalent,
    }
}

// C: cpio/cmdline.c:57
static CPIO_LONGOPTS: &[LongOpt] = &[
    lo("b64encode", false, OPTION_B64ENCODE),
    lo("binary", false, b'7' as i32),
    lo("create", false, b'o' as i32),
    lo("dereference", false, b'L' as i32),
    lo("dot", false, b'V' as i32),
    lo("extract", false, b'i' as i32),
    lo("file", true, b'F' as i32),
    lo("format", true, b'H' as i32),
    lo("grzip", false, OPTION_GRZIP),
    lo("help", false, b'h' as i32),
    lo("insecure", false, OPTION_INSECURE),
    lo("link", false, b'l' as i32),
    lo("list", false, b't' as i32),
    lo("lrzip", false, OPTION_LRZIP),
    lo("lz4", false, OPTION_LZ4),
    lo("lzma", false, OPTION_LZMA),
    lo("lzop", false, OPTION_LZOP),
    lo("make-directories", false, b'd' as i32),
    lo("no-preserve-owner", false, OPTION_NO_PRESERVE_OWNER),
    lo("null", false, b'0' as i32),
    lo("numeric-uid-gid", false, b'n' as i32),
    lo("owner", true, b'R' as i32),
    lo("passphrase", true, OPTION_PASSPHRASE),
    lo("pass-through", false, b'p' as i32),
    lo("preserve-modification-time", false, b'm' as i32),
    lo("preserve-owner", false, OPTION_PRESERVE_OWNER),
    lo("pwb", false, b'6' as i32),
    lo("quiet", false, OPTION_QUIET),
    lo("unconditional", false, b'u' as i32),
    lo("uuencode", false, OPTION_UUENCODE),
    lo("verbose", false, b'v' as i32),
    lo("version", false, OPTION_VERSION),
    lo("xz", false, b'J' as i32),
    lo("zstd", false, OPTION_ZSTD),
];

/// `cpio->argv[0]` (the next unconsumed word), `None` for the terminating NULL.
fn argv0(cpio: &Cpio) -> Option<&Vec<u8>> {
    cpio.argv.get(cpio.argv_pos)
}

/// `opt_word[off]`, 0 past the end (C string terminator).
fn ow(cpio: &Cpio, off: usize) -> u8 {
    cpio.opt_word.get(off).copied().unwrap_or(0)
}

/// `cpio_getopt`: returns the next option (a short option character or an `OPTION_*` code),
/// `'?'` on error, or `-1` at the end of the options.
// C: cpio/cmdline.c:107
pub fn cpio_getopt(cpio: &mut Cpio) -> i32 {
    loop {
        let mut long_prefix = "--";
        let mut opt: i32 = b'?' as i32;
        let mut required = false;
        cpio.argument = None;

        // First time through, initialize everything.
        if cpio.getopt_state == GetoptState::Start {
            // Skip program name.
            cpio.argv_pos += 1;
            cpio.getopt_state = GetoptState::NextWord;
        }

        // We're ready to look at the next word in argv.
        if cpio.getopt_state == GetoptState::NextWord {
            // No more arguments, so no more options.
            let w = match argv0(cpio) {
                None => return -1,
                Some(w) => w,
            };
            // Doesn't start with '-', so no more options.
            if w.first() != Some(&b'-') {
                return -1;
            }
            // "--" marks end of options; consume it and return.
            if w.as_slice() == b"--" {
                cpio.argv_pos += 1;
                return -1;
            }
            // Get next word for parsing.
            cpio.opt_word = w.clone();
            cpio.argv_pos += 1;
            if ow(cpio, 1) == b'-' {
                // Set up long option parser.
                cpio.getopt_state = GetoptState::Long;
                cpio.opt_off = 2; // Skip leading '--'
            } else {
                // Set up short option parser.
                cpio.getopt_state = GetoptState::Short;
                cpio.opt_off = 1; // Skip leading '-'
            }
        }

        // We're parsing a group of POSIX-style single-character options.
        if cpio.getopt_state == GetoptState::Short {
            // Peel next option off of a group of short options.
            let c = ow(cpio, cpio.opt_off);
            cpio.opt_off += 1;
            if c == 0 {
                // End of this group; recurse to get next option.
                cpio.getopt_state = GetoptState::NextWord;
                continue;
            }
            opt = c as i8 as i32;

            // Does this option take an argument?
            let p = if c == 0 {
                None
            } else {
                SHORT_OPTIONS.iter().position(|&x| x == c)
            };
            let p = match p {
                None => return b'?' as i32,
                Some(p) => p,
            };
            if SHORT_OPTIONS.get(p + 1) == Some(&b':') {
                required = true;
            }

            // If it takes an argument, parse that.
            if required {
                // If arg is run-in, opt_word already points to it.
                if ow(cpio, cpio.opt_off) == 0 {
                    // Otherwise, pick up the next word.
                    match argv0(cpio) {
                        None => {
                            lafe_warnc!(0, "Option -{} requires an argument", c as char);
                            return b'?' as i32;
                        }
                        Some(w) => {
                            cpio.opt_word = w.clone();
                            cpio.opt_off = 0;
                            cpio.argv_pos += 1;
                        }
                    }
                }
                if c == b'W' {
                    cpio.getopt_state = GetoptState::Long;
                    long_prefix = "-W "; // For clearer errors.
                } else {
                    cpio.getopt_state = GetoptState::NextWord;
                    cpio.argument =
                        Some(cpio.opt_word[cpio.opt_off.min(cpio.opt_word.len())..].to_vec());
                }
            }
        }

        // We're reading a long option, including -W long=arg convention.
        if cpio.getopt_state == GetoptState::Long {
            // After this long option, we'll be starting a new word.
            cpio.getopt_state = GetoptState::NextWord;

            let word: Vec<u8> = cpio.opt_word[cpio.opt_off.min(cpio.opt_word.len())..].to_vec();
            // Option name ends at '=' if there is one.
            let optlength = match word.iter().position(|&b| b == b'=') {
                Some(i) => {
                    cpio.argument = Some(word[i + 1..].to_vec());
                    i
                }
                None => word.len(),
            };

            // Search the table for an unambiguous match.
            let mut matched: Option<&LongOpt> = None;
            let mut match2: Option<&LongOpt> = None;
            let first = word.first().copied().unwrap_or(0);
            for popt in CPIO_LONGOPTS {
                // Short-circuit if first chars don't match.
                if popt.name.as_bytes()[0] != first {
                    continue;
                }
                // If option is a prefix of name in table, record it.
                if popt.name.as_bytes().starts_with(&word[..optlength]) {
                    match2 = matched; // Record up to two matches.
                    matched = Some(popt);
                    // If it's an exact match, we're done.
                    if popt.name.len() == optlength {
                        match2 = None; // Forget the others.
                        break;
                    }
                }
            }

            // Fail if there wasn't a unique match.
            let matched = match matched {
                None => {
                    lafe_warnc!(0, "Option {}{} is not supported", long_prefix, lossy(&word));
                    return b'?' as i32;
                }
                Some(m) => m,
            };
            if let Some(m2) = match2 {
                lafe_warnc!(
                    0,
                    "Ambiguous option {}{} (matches --{} and --{})",
                    long_prefix,
                    lossy(&word),
                    matched.name,
                    m2.name
                );
                return b'?' as i32;
            }

            // We've found a unique match; does it need an argument?
            if matched.required {
                // Argument required: get next word if necessary.
                if cpio.argument.is_none() {
                    match argv0(cpio) {
                        None => {
                            lafe_warnc!(
                                0,
                                "Option {}{} requires an argument",
                                long_prefix,
                                matched.name
                            );
                            return b'?' as i32;
                        }
                        Some(w) => {
                            cpio.argument = Some(w.clone());
                            cpio.argv_pos += 1;
                        }
                    }
                }
            } else if cpio.argument.is_some() {
                // Argument forbidden: fail if there is one.
                lafe_warnc!(
                    0,
                    "Option {}{} does not allow an argument",
                    long_prefix,
                    matched.name
                );
                return b'?' as i32;
            }
            return matched.equivalent;
        }

        return opt;
    }
}

/// `strtoul(s, &end, 10)`: `(value, end index, ERANGE)`.  The value of a leading `-` is
/// negated modulo 2^64 as in C.
fn strtoul10(s: &[u8]) -> (u64, usize, bool) {
    let mut i = 0;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let ds = i;
    let mut v: u64 = 0;
    let mut range = false;
    while i < s.len() && s[i].is_ascii_digit() {
        let d = (s[i] - b'0') as u64;
        match v.checked_mul(10).and_then(|x| x.checked_add(d)) {
            Some(n) => v = n,
            None => range = true,
        }
        i += 1;
    }
    if i == ds {
        // No digits: no conversion, endptr = nptr.
        return (0, 0, false);
    }
    if range {
        return (u64::MAX, i, true);
    }
    (if neg { v.wrapping_neg() } else { v }, i, false)
}

/// `strtol(s, &end, 10)`: `(value, end index, ERANGE)`.
pub fn strtol10(s: &[u8]) -> (i64, usize, bool) {
    let mut i = 0;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let ds = i;
    let mut v: i128 = 0;
    let mut range = false;
    while i < s.len() && s[i].is_ascii_digit() {
        if v < (1i128 << 70) {
            v = v * 10 + (s[i] - b'0') as i128;
        }
        i += 1;
    }
    if i == ds {
        return (0, 0, false);
    }
    if neg {
        v = -v;
    }
    let mut out = v as i64;
    if v > i64::MAX as i128 {
        out = i64::MAX;
        range = true;
    } else if v < i64::MIN as i128 {
        out = i64::MIN;
        range = true;
    }
    (out, i, range)
}

/// `snprintf(errbuff, 128, "Couldn't lookup <what> ``%s''", name)`.
fn lookup_error(what: &str, name: &[u8]) -> Vec<u8> {
    let mut m = format!("Couldn't lookup {} ``", what).into_bytes();
    m.extend_from_slice(name);
    m.extend_from_slice(b"''");
    m.truncate(127);
    m
}

/// `owner_parse`: parse `[user][:.][group]`.  `Err` carries the message of `*errmsg`.
// C: cpio/cmdline.c:296
pub fn owner_parse(spec: &[u8], owner: &mut CpioOwner) -> Result<(), Vec<u8>> {
    owner.uid = -1;
    owner.gid = -1;
    owner.uname = None;
    owner.gname = None;

    if spec.is_empty() {
        return Err(b"Invalid empty user/group spec".to_vec());
    }

    // Split spec into [user][:.][group]
    //  u -> first char of username, None if no username
    //  ue -> first char after username (colon, period, or end)
    //  g -> first char of group name
    let (u, ue, g): (Option<usize>, usize, usize);
    if spec[0] == b':' || spec[0] == b'.' {
        // If spec starts with ':' or '.', then just group.
        u = None;
        ue = 0;
        g = 1;
    } else {
        // Otherwise, [user] or [user][:] or [user][:][group]
        u = Some(0);
        let mut e = 0;
        while e < spec.len() && spec[e] != b':' && spec[e] != b'.' {
            e += 1;
        }
        ue = e;
        g = if e < spec.len() { e + 1 } else { e };
    }

    if let Some(u) = u {
        // Look up user: ue is first char after end of user.
        let user = &spec[u..ue];
        if let Some((uid, gid, name)) = sys::getpwnam(user) {
            owner.uid = uid as i32;
            owner.uname = Some(name);
            if ue < spec.len() {
                owner.gid = gid as i32;
            }
        } else {
            let (v, end, range) = strtoul10(user);
            owner.uid = v as i32;
            if range || end != user.len() {
                return Err(lookup_error("user", user));
            }
        }
    }

    let grp = &spec[g.min(spec.len())..];
    if !grp.is_empty() {
        if let Some((gid, name)) = sys::getgrnam(grp) {
            owner.gid = gid as i32;
            owner.gname = Some(name);
        } else {
            let (v, end, range) = strtoul10(grp);
            owner.gid = v as i32;
            if range || end != grp.len() {
                return Err(lookup_error("group", grp));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cpio(args: &[&str]) -> Cpio {
        let mut v: Vec<Vec<u8>> = vec![b"bsdcpio".to_vec()];
        v.extend(args.iter().map(|a| a.as_bytes().to_vec()));
        Cpio::new(v)
    }

    /// All `(opt, argument)` pairs plus the remaining non-option words.
    fn parse(args: &[&str]) -> (Vec<(i32, Option<String>)>, Vec<String>) {
        let mut c = cpio(args);
        let mut out = vec![];
        loop {
            let o = cpio_getopt(&mut c);
            if o == -1 {
                break;
            }
            out.push((
                o,
                c.argument
                    .as_ref()
                    .map(|a| String::from_utf8_lossy(a).into_owned()),
            ));
        }
        let rest = c.argv[c.argv_pos..]
            .iter()
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        (out, rest)
    }

    fn ch(c: char) -> i32 {
        c as i32
    }

    #[test]
    fn short_groups_and_run_in_arguments() {
        let (o, rest) = parse(&["-iv", "-C", "512", "-F", "arch", "-Hnewc", "pat"]);
        assert_eq!(
            o,
            vec![
                (ch('i'), None),
                (ch('v'), None),
                (ch('C'), Some("512".into())),
                (ch('F'), Some("arch".into())),
                (ch('H'), Some("newc".into())),
            ]
        );
        assert_eq!(rest, vec!["pat"]);
    }

    #[test]
    fn short_group_with_argument_in_the_middle() {
        let (o, _) = parse(&["-vIfile", "-o"]);
        assert_eq!(
            o,
            vec![
                (ch('v'), None),
                (ch('I'), Some("file".into())),
                (ch('o'), None)
            ]
        );
    }

    #[test]
    fn double_dash_ends_options() {
        let (o, rest) = parse(&["-i", "--", "-v", "x"]);
        assert_eq!(o, vec![(ch('i'), None)]);
        assert_eq!(rest, vec!["-v", "x"]);
    }

    #[test]
    fn first_non_option_ends_options() {
        let (o, rest) = parse(&["-i", "pat", "-v"]);
        assert_eq!(o, vec![(ch('i'), None)]);
        assert_eq!(rest, vec!["pat", "-v"]);
    }

    #[test]
    fn lone_dash_is_not_an_option_but_a_word() {
        // "-" starts with '-' and is not "--": the short parser sees an empty group.
        let (o, rest) = parse(&["-", "x"]);
        assert_eq!(o, vec![]);
        assert_eq!(rest, vec!["x"]);
    }

    #[test]
    fn long_options_exact_abbreviated_and_with_equals() {
        let (o, _) = parse(&[
            "--extract",
            "--verb",
            "--format=odc",
            "--file",
            "a",
            "--no-p",
            "--passp=x",
        ]);
        assert_eq!(
            o,
            vec![
                (ch('i'), None),
                (ch('v'), None),
                (ch('H'), Some("odc".into())),
                (ch('F'), Some("a".into())),
                (OPTION_NO_PRESERVE_OWNER, None),
                (OPTION_PASSPHRASE, Some("x".into())),
            ]
        );
    }

    #[test]
    fn long_option_exact_match_beats_prefix() {
        // "lz4" is exact although "lzma" does not match; "xz" exact; "link" vs "list".
        let (o, _) = parse(&["--lz4", "--xz", "--link", "--list", "--lzm"]);
        assert_eq!(
            o,
            vec![
                (OPTION_LZ4, None),
                (ch('J'), None),
                (ch('l'), None),
                (ch('t'), None),
                (OPTION_LZMA, None)
            ]
        );
    }

    #[test]
    fn ambiguous_and_unknown_long_options_return_question_mark() {
        assert_eq!(parse(&["--l"]).0, vec![(ch('?'), None)]);
        assert_eq!(parse(&["--version=3"]).0, vec![(ch('?'), Some("3".into()))]);
        assert_eq!(parse(&["--nonsense"]).0, vec![(ch('?'), None)]);
        assert_eq!(parse(&["--format"]).0, vec![(ch('?'), None)]);
        assert_eq!(parse(&["--=x"]).0, vec![(ch('?'), Some("x".into()))]);
    }

    #[test]
    fn unknown_and_unterminated_short_options() {
        assert_eq!(parse(&["-q"]).0, vec![(ch('?'), None)]);
        assert_eq!(parse(&["-:"]).0, vec![(ch(':'), None)]);
        assert_eq!(parse(&["-C"]).0, vec![(ch('?'), None)]);
        assert_eq!(parse(&["-F"]).0, vec![(ch('?'), None)]);
    }

    #[test]
    fn dash_w_long_convention() {
        let (o, _) = parse(&[
            "-W",
            "lzma",
            "-Wformat=odc",
            "-W",
            "format",
            "bin",
            "-Wbogus",
        ]);
        assert_eq!(
            o,
            vec![
                (OPTION_LZMA, None),
                (ch('H'), Some("odc".into())),
                (ch('H'), Some("bin".into())),
                (ch('?'), None),
            ]
        );
        assert_eq!(parse(&["-W"]).0, vec![(ch('?'), None)]);
    }

    #[test]
    fn long_option_argument_may_be_empty() {
        let (o, _) = parse(&["--file="]);
        assert_eq!(o, vec![(ch('F'), Some(String::new()))]);
    }

    #[test]
    fn strtol_semantics() {
        assert_eq!(strtol10(b"123x"), (123, 3, false));
        assert_eq!(strtol10(b"  -5"), (-5, 4, false));
        assert_eq!(strtol10(b"x"), (0, 0, false));
        assert_eq!(strtol10(b"99999999999999999999"), (i64::MAX, 20, true));
        assert_eq!(strtoul10(b"-1"), (u64::MAX, 2, false));
        assert_eq!(strtoul10(b"12"), (12, 2, false));
    }

    #[test]
    fn owner_numeric_forms() {
        let mut o = CpioOwner::default();
        assert_eq!(owner_parse(b"1234:5678", &mut o), Ok(()));
        assert_eq!(
            (o.uid, o.gid, o.uname.clone(), o.gname.clone()),
            (1234, 5678, None, None)
        );
        assert_eq!(owner_parse(b"4321", &mut o), Ok(()));
        assert_eq!((o.uid, o.gid), (4321, -1));
        assert_eq!(owner_parse(b":77", &mut o), Ok(()));
        assert_eq!((o.uid, o.gid), (-1, 77));
        assert_eq!(owner_parse(b".88", &mut o), Ok(()));
        assert_eq!((o.uid, o.gid), (-1, 88));
        assert_eq!(owner_parse(b"9.", &mut o), Ok(()));
        assert_eq!((o.uid, o.gid), (9, -1));
    }

    #[test]
    fn owner_errors() {
        let mut o = CpioOwner::default();
        assert_eq!(
            owner_parse(b"", &mut o),
            Err(b"Invalid empty user/group spec".to_vec())
        );
        assert_eq!(
            owner_parse(b"no-such-user-xyz", &mut o),
            Err(b"Couldn't lookup user ``no-such-user-xyz''".to_vec())
        );
        assert_eq!(
            owner_parse(b"1:no-such-group-xyz", &mut o),
            Err(b"Couldn't lookup group ``no-such-group-xyz''".to_vec())
        );
    }

    #[test]
    fn owner_names_resolve_through_passwd() {
        let mut o = CpioOwner::default();
        assert_eq!(owner_parse(b"root:root", &mut o), Ok(()));
        assert_eq!((o.uid, o.gid), (0, 0));
        assert_eq!(o.uname.as_deref(), Some(&b"root"[..]));
        assert_eq!(o.gname.as_deref(), Some(&b"root"[..]));
        // "root:" takes the user's primary group.
        assert_eq!(owner_parse(b"root:", &mut o), Ok(()));
        assert_eq!((o.uid, o.gid), (0, 0));
    }
}
