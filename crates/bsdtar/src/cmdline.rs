//! `bsdtar_getopt`: the command-line parser with its long-option table.
//!
//! C: tar/cmdline.c

use crate::bsdtar::*;
use libarchive_fe::lafe_warnc;

/// Short options for tar.  C: tar/cmdline.c:29
const SHORT_OPTIONS: &[u8] = b"aBb:C:cf:HhI:JjkLlmnOoPpqrSs:T:tUuvW:wX:xyZz";

/// `struct bsdtar_option`.
struct BsdtarOption {
    name: &'static str,
    /// true if this option requires an argument.
    required: bool,
    /// Equivalent short option.
    equivalent: i32,
}

macro_rules! lo {
    ($n:expr, $r:expr, $e:expr) => {
        BsdtarOption {
            name: $n,
            required: $r != 0,
            equivalent: $e as i32,
        }
    };
}

/// Long options for tar.  C: tar/cmdline.c:41
static TAR_LONGOPTS: &[BsdtarOption] = &[
    lo!("absolute-paths", 0, b'P'),
    lo!("append", 0, b'r'),
    lo!("acls", 0, OPTION_ACLS),
    lo!("auto-compress", 0, b'a'),
    lo!("b64encode", 0, OPTION_B64ENCODE),
    lo!("block-size", 1, b'b'),
    lo!("blocking-factor", 1, b'b'),
    lo!("bunzip2", 0, b'j'),
    lo!("bzip", 0, b'j'),
    lo!("bzip2", 0, b'j'),
    lo!("cd", 1, b'C'),
    lo!("check-links", 0, OPTION_CHECK_LINKS),
    lo!("chroot", 0, OPTION_CHROOT),
    lo!("clamp-mtime", 0, OPTION_CLAMP_MTIME),
    lo!("clear-nochange-fflags", 0, OPTION_CLEAR_NOCHANGE_FFLAGS),
    lo!("compress", 0, b'Z'),
    lo!("confirmation", 0, b'w'),
    lo!("create", 0, b'c'),
    lo!("dereference", 0, b'L'),
    lo!("directory", 1, b'C'),
    lo!("disable-copyfile", 0, OPTION_NO_MAC_METADATA),
    lo!("exclude", 1, OPTION_EXCLUDE),
    lo!("exclude-from", 1, b'X'),
    lo!("exclude-vcs", 0, OPTION_EXCLUDE_VCS),
    lo!("extract", 0, b'x'),
    lo!("fast-read", 0, b'q'),
    lo!("fflags", 0, OPTION_FFLAGS),
    lo!("file", 1, b'f'),
    lo!("files-from", 1, b'T'),
    lo!("format", 1, OPTION_FORMAT),
    lo!("gid", 1, OPTION_GID),
    lo!("gname", 1, OPTION_GNAME),
    lo!("group", 1, OPTION_GROUP),
    lo!("grzip", 0, OPTION_GRZIP),
    lo!("gunzip", 0, b'z'),
    lo!("gzip", 0, b'z'),
    lo!("help", 0, OPTION_HELP),
    lo!("hfsCompression", 0, OPTION_HFS_COMPRESSION),
    lo!("ignore-zeros", 0, OPTION_IGNORE_ZEROS),
    lo!("include", 1, OPTION_INCLUDE),
    lo!("insecure", 0, b'P'),
    lo!("interactive", 0, b'w'),
    lo!("keep-newer-files", 0, OPTION_KEEP_NEWER_FILES),
    lo!("keep-old-files", 0, b'k'),
    lo!("list", 0, b't'),
    lo!("lrzip", 0, OPTION_LRZIP),
    lo!("lz4", 0, OPTION_LZ4),
    lo!("lzip", 0, OPTION_LZIP),
    lo!("lzma", 0, OPTION_LZMA),
    lo!("lzop", 0, OPTION_LZOP),
    lo!("mac-metadata", 0, OPTION_MAC_METADATA),
    lo!("modification-time", 0, b'm'),
    lo!("mtime", 1, OPTION_MTIME),
    lo!("newer", 1, OPTION_NEWER_CTIME),
    lo!("newer-ctime", 1, OPTION_NEWER_CTIME),
    lo!("newer-ctime-than", 1, OPTION_NEWER_CTIME_THAN),
    lo!("newer-mtime", 1, OPTION_NEWER_MTIME),
    lo!("newer-mtime-than", 1, OPTION_NEWER_MTIME_THAN),
    lo!("newer-than", 1, OPTION_NEWER_CTIME_THAN),
    lo!("no-acls", 0, OPTION_NO_ACLS),
    lo!("no-fflags", 0, OPTION_NO_FFLAGS),
    lo!("no-mac-metadata", 0, OPTION_NO_MAC_METADATA),
    lo!("no-read-sparse", 0, OPTION_NO_READ_SPARSE),
    lo!("no-recursion", 0, b'n'),
    lo!("no-safe-writes", 0, OPTION_NO_SAFE_WRITES),
    lo!("no-same-owner", 0, OPTION_NO_SAME_OWNER),
    lo!("no-same-permissions", 0, OPTION_NO_SAME_PERMISSIONS),
    lo!("no-xattr", 0, OPTION_NO_XATTRS),
    lo!("no-xattrs", 0, OPTION_NO_XATTRS),
    lo!("nodump", 0, OPTION_NODUMP),
    lo!(
        "nopreserveHFSCompression",
        0,
        OPTION_NOPRESERVE_HFS_COMPRESSION
    ),
    lo!("norecurse", 0, b'n'),
    lo!("null", 0, OPTION_NULL),
    lo!("numeric-owner", 0, OPTION_NUMERIC_OWNER),
    lo!("older", 1, OPTION_OLDER_CTIME),
    lo!("older-ctime", 1, OPTION_OLDER_CTIME),
    lo!("older-ctime-than", 1, OPTION_OLDER_CTIME_THAN),
    lo!("older-mtime", 1, OPTION_OLDER_MTIME),
    lo!("older-mtime-than", 1, OPTION_OLDER_MTIME_THAN),
    lo!("older-than", 1, OPTION_OLDER_CTIME_THAN),
    lo!("one-file-system", 0, OPTION_ONE_FILE_SYSTEM),
    lo!("options", 1, OPTION_OPTIONS),
    lo!("owner", 1, OPTION_OWNER),
    lo!("passphrase", 1, OPTION_PASSPHRASE),
    lo!("posix", 0, OPTION_POSIX),
    lo!("preserve-permissions", 0, b'p'),
    lo!("read-full-blocks", 0, b'B'),
    lo!("read-sparse", 0, OPTION_READ_SPARSE),
    lo!("safe-writes", 0, OPTION_SAFE_WRITES),
    lo!("same-owner", 0, OPTION_SAME_OWNER),
    lo!("same-permissions", 0, b'p'),
    lo!("strip-components", 1, OPTION_STRIP_COMPONENTS),
    lo!("to-stdout", 0, b'O'),
    lo!("totals", 0, OPTION_TOTALS),
    lo!("uid", 1, OPTION_UID),
    lo!("uname", 1, OPTION_UNAME),
    lo!("uncompress", 0, b'Z'),
    lo!("unlink", 0, b'U'),
    lo!("unlink-first", 0, b'U'),
    lo!("update", 0, b'u'),
    lo!("use-compress-program", 1, OPTION_USE_COMPRESS_PROGRAM),
    lo!("uuencode", 0, OPTION_UUENCODE),
    lo!("verbose", 0, b'v'),
    lo!("version", 0, OPTION_VERSION),
    lo!("xattrs", 0, OPTION_XATTRS),
    lo!("xz", 0, b'J'),
    lo!("zstd", 0, OPTION_ZSTD),
];

fn lossy(b: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(b)
}

impl Bsdtar {
    /// `bsdtar_getopt`: next option, `-1` at the end of the options, `'?'` on an error (after
    /// a `lafe_warnc` diagnostic).  Sets `self.go.argument`.
    pub fn getopt(&mut self) -> i32 {
        self.go.getopt_with(&mut |m| lafe_warnc!(0, "{}", m))
    }
}

impl Getopt {
    /// The `getopt_word[pos]` C-string view: NUL beyond the end.
    fn word_at(&self, i: usize) -> u8 {
        self.word.get(i).copied().unwrap_or(0)
    }

    /// Same as [`Bsdtar::getopt`] with the diagnostics routed to `warn` (used by the unit tests).
    // C: tar/cmdline.c:182
    pub fn getopt_with(&mut self, warn: &mut dyn FnMut(String)) -> i32 {
        let mut long_prefix;
        let mut opt: i32;
        let mut required;

        'again: loop {
            long_prefix = "--";
            opt = b'?' as i32;
            required = false;
            self.argument = None;

            // First time through, initialize everything.
            if self.state == GetoptState::Start {
                // Skip program name.
                self.argv_pos += 1;
                if self.cur_arg().is_none() {
                    return -1;
                }
                // Decide between "new style" and "old style" arguments.
                if self.cur_arg().unwrap().first() == Some(&b'-') {
                    self.state = GetoptState::NextWord;
                } else {
                    self.state = GetoptState::OldTar;
                    self.word = self.cur_arg().unwrap().to_vec();
                    self.pos = 0;
                    self.argv_pos += 1;
                }
            }

            // We're parsing old-style tar arguments
            if self.state == GetoptState::OldTar {
                // Get the next option character.
                let c = self.word_at(self.pos);
                self.pos += 1;
                opt = c as i32;
                if c == 0 {
                    // New-style args can follow old-style.
                    self.state = GetoptState::NextWord;
                } else {
                    // See if it takes an argument.
                    let idx = match SHORT_OPTIONS.iter().position(|&x| x == c) {
                        Some(i) => i,
                        None => return b'?' as i32,
                    };
                    if SHORT_OPTIONS.get(idx + 1) == Some(&b':') {
                        match self.cur_arg() {
                            None => {
                                warn(format!("Option {} requires an argument", c as char));
                                return b'?' as i32;
                            }
                            Some(a) => self.argument = Some(a.to_vec()),
                        }
                        self.argv_pos += 1;
                    }
                }
            }

            // We're ready to look at the next word in argv.
            if self.state == GetoptState::NextWord {
                // No more arguments, so no more options.
                let cur = match self.cur_arg() {
                    None => return -1,
                    Some(c) => c,
                };
                // Doesn't start with '-', so no more options.
                if cur.first() != Some(&b'-') {
                    return -1;
                }
                // "--" marks end of options; consume it and return.
                if cur == b"--" {
                    self.argv_pos += 1;
                    return -1;
                }
                // Get next word for parsing.
                self.word = cur.to_vec();
                self.pos = 0;
                self.argv_pos += 1;
                if self.word_at(1) == b'-' {
                    // Set up long option parser.
                    self.state = GetoptState::Long;
                    self.pos += 2; // Skip leading '--'
                } else {
                    // Set up short option parser.
                    self.state = GetoptState::Short;
                    self.pos += 1; // Skip leading '-'
                }
            }

            // We're parsing a group of POSIX-style single-character options.
            if self.state == GetoptState::Short {
                // Peel next option off of a group of short options.
                let c = self.word_at(self.pos);
                self.pos += 1;
                opt = c as i32;
                if c == 0 {
                    // End of this group; recurse to get next option.
                    self.state = GetoptState::NextWord;
                    continue 'again;
                }

                // Does this option take an argument?
                let idx = match SHORT_OPTIONS.iter().position(|&x| x == c) {
                    Some(i) => i,
                    None => return b'?' as i32,
                };
                if SHORT_OPTIONS.get(idx + 1) == Some(&b':') {
                    required = true;
                }

                // If it takes an argument, parse that.
                if required {
                    // If arg is run-in, getopt_word already points to it.
                    if self.word_at(self.pos) == 0 {
                        // Otherwise, pick up the next word.
                        match self.cur_arg() {
                            None => {
                                warn(format!("Option -{} requires an argument", c as char));
                                return b'?' as i32;
                            }
                            Some(w) => {
                                self.word = w.to_vec();
                                self.pos = 0;
                            }
                        }
                        self.argv_pos += 1;
                    }
                    if c == b'W' {
                        self.state = GetoptState::Long;
                        long_prefix = "-W "; // For clearer errors.
                    } else {
                        self.state = GetoptState::NextWord;
                        self.argument = Some(self.word[self.pos..].to_vec());
                    }
                }
            }

            // We're reading a long option, including -W long=arg convention.
            if self.state == GetoptState::Long {
                // After this long option, we'll be starting a new word.
                self.state = GetoptState::NextWord;

                let word: Vec<u8> = self.word[self.pos.min(self.word.len())..].to_vec();
                // Option name ends at '=' if there is one.
                let optlength;
                if let Some(eq) = word.iter().position(|&b| b == b'=') {
                    optlength = eq;
                    self.argument = Some(word[eq + 1..].to_vec());
                } else {
                    optlength = word.len();
                }

                // Search the table for an unambiguous match.
                let mut matched: Option<&BsdtarOption> = None;
                let mut match2: Option<&BsdtarOption> = None;
                for popt in TAR_LONGOPTS {
                    // Short-circuit if first chars don't match.
                    if popt.name.as_bytes()[0] != word.first().copied().unwrap_or(0) {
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
                let m = match matched {
                    None => {
                        warn(format!(
                            "Option {}{} is not supported",
                            long_prefix,
                            lossy(&word)
                        ));
                        return b'?' as i32;
                    }
                    Some(m) => m,
                };
                if let Some(m2) = match2 {
                    warn(format!(
                        "Ambiguous option {}{} (matches --{} and --{})",
                        long_prefix,
                        lossy(&word),
                        m.name,
                        m2.name
                    ));
                    return b'?' as i32;
                }

                // We've found a unique match; does it need an argument?
                if m.required {
                    // Argument required: get next word if necessary.
                    if self.argument.is_none() {
                        match self.cur_arg() {
                            None => {
                                warn(format!(
                                    "Option {}{} requires an argument",
                                    long_prefix, m.name
                                ));
                                return b'?' as i32;
                            }
                            Some(a) => self.argument = Some(a.to_vec()),
                        }
                        self.argv_pos += 1;
                    }
                } else {
                    // Argument forbidden: fail if there is one.
                    if self.argument.is_some() {
                        warn(format!(
                            "Option {}{} does not allow an argument",
                            long_prefix, m.name
                        ));
                        return b'?' as i32;
                    }
                }
                return m.equivalent;
            }

            return opt;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bt(args: &[&str]) -> Getopt {
        let mut v: Vec<Vec<u8>> = vec![b"bsdtar".to_vec()];
        v.extend(args.iter().map(|a| a.as_bytes().to_vec()));
        Getopt::new(v)
    }

    type Parsed = (Vec<(i32, Option<String>)>, Vec<String>, Vec<String>);

    /// Parse everything; each item is `(opt, argument)`, errors are `(63, "<message>")`.
    fn parse(args: &[&str]) -> Parsed {
        let mut b = bt(args);
        let mut out = vec![];
        let mut warns = vec![];
        loop {
            let mut w = |m: String| warns.push(m);
            let o = b.getopt_with(&mut w);
            if o == -1 {
                break;
            }
            let arg = b
                .argument
                .as_ref()
                .map(|a| String::from_utf8_lossy(a).into_owned());
            out.push((o, arg));
            if o == b'?' as i32 {
                break;
            }
        }
        let rest = b.argv[b.argv_pos.min(b.argv.len())..]
            .iter()
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        (out, warns, rest)
    }

    fn opts(args: &[&str]) -> Vec<i32> {
        parse(args).0.into_iter().map(|x| x.0).collect()
    }

    #[test]
    fn short_groups_and_arguments() {
        let (o, w, rest) = parse(&["-cvf", "a.tar", "x", "y"]);
        assert_eq!(
            o,
            vec![
                (b'c' as i32, None),
                (b'v' as i32, None),
                (b'f' as i32, Some("a.tar".into()))
            ]
        );
        assert!(w.is_empty());
        assert_eq!(rest, vec!["x", "y"]);
        // run-in argument
        let (o, _, _) = parse(&["-fa.tar", "-C/tmp"]);
        assert_eq!(
            o,
            vec![
                (b'f' as i32, Some("a.tar".into())),
                (b'C' as i32, Some("/tmp".into()))
            ]
        );
    }

    #[test]
    fn old_style() {
        let (o, _, rest) = parse(&["xbf", "32", "arch.tar", "-P", "--format=pax", "file"]);
        assert_eq!(
            o,
            vec![
                (b'x' as i32, None),
                (b'b' as i32, Some("32".into())),
                (b'f' as i32, Some("arch.tar".into())),
                (b'P' as i32, None),
                (OPTION_FORMAT, Some("pax".into())),
            ]
        );
        assert_eq!(rest, vec!["file"]);
        let (o, w, _) = parse(&["xf"]);
        assert_eq!(o, vec![(b'x' as i32, None), (b'?' as i32, None)]);
        assert_eq!(w, vec!["Option f requires an argument"]);
        // Unknown old-style letter: silent '?'.
        let (o, w, _) = parse(&["cQ"]);
        assert_eq!(o, vec![(b'c' as i32, None), (b'?' as i32, None)]);
        assert!(w.is_empty());
    }

    #[test]
    fn double_dash_and_non_option() {
        let (o, _, rest) = parse(&["-c", "--", "-x", "y"]);
        assert_eq!(o, vec![(b'c' as i32, None)]);
        assert_eq!(rest, vec!["-x", "y"]);
        let (o, _, rest) = parse(&["-c", "file", "-x"]);
        assert_eq!(o.len(), 1);
        assert_eq!(rest, vec!["file", "-x"]);
        // A lone "-" is a (short) option word with no letters.
        let (o, _, rest) = parse(&["-c", "-", "x"]);
        assert_eq!(o.len(), 1);
        assert_eq!(rest, vec!["x"]);
        assert_eq!(opts(&[]), Vec::<i32>::new());
    }

    #[test]
    fn long_exact_equals_and_next_word() {
        let (o, _, _) = parse(&["--file=a.tar", "--directory", "/x", "--create"]);
        assert_eq!(
            o,
            vec![
                (b'f' as i32, Some("a.tar".into())),
                (b'C' as i32, Some("/x".into())),
                (b'c' as i32, None)
            ]
        );
        // `--file=` gives an empty argument.
        let (o, _, _) = parse(&["--file="]);
        assert_eq!(o, vec![(b'f' as i32, Some("".into()))]);
    }

    #[test]
    fn long_abbreviations() {
        // Unique prefixes.
        assert_eq!(opts(&["--cre"]), vec![b'c' as i32]);
        assert_eq!(opts(&["--xz"]), vec![b'J' as i32]);
        assert_eq!(opts(&["--verb"]), vec![b'v' as i32]);
        assert_eq!(opts(&["--zs"]), vec![OPTION_ZSTD]);
        let (o, w, _) = parse(&["--strip"]);
        assert_eq!(o, vec![(b'?' as i32, None)]);
        assert_eq!(w, vec!["Option --strip-components requires an argument"]);
        // Exact match wins over a longer name sharing the prefix.
        let (o, _, _) = parse(&["--newer=x"]);
        assert_eq!(o, vec![(OPTION_NEWER_CTIME, Some("x".into()))]);
        let (o, _, _) = parse(&["--older=x", "--bzip2", "--bzip", "--lzma"]);
        assert_eq!(
            o.iter().map(|x| x.0).collect::<Vec<_>>(),
            vec![OPTION_OLDER_CTIME, b'j' as i32, b'j' as i32, OPTION_LZMA]
        );
        // Ambiguous: --no matches many; the table records the last two matches in table order.
        let (o, w, _) = parse(&["--no"]);
        assert_eq!(o, vec![(b'?' as i32, None)]);
        assert_eq!(
            w,
            vec!["Ambiguous option --no (matches --norecurse and --nopreserveHFSCompression)"]
        );
        let (_, w, _) = parse(&["--l"]);
        assert_eq!(w, vec!["Ambiguous option --l (matches --lzop and --lzma)"]);
        let (_, w, _) = parse(&["--bz"]);
        assert_eq!(
            w,
            vec!["Ambiguous option --bz (matches --bzip2 and --bzip)"]
        );
        // Unknown.
        let (o, w, _) = parse(&["--frobnicate"]);
        assert_eq!(o, vec![(b'?' as i32, None)]);
        assert_eq!(w, vec!["Option --frobnicate is not supported"]);
        let (_, w, _) = parse(&["--=x"]);
        assert_eq!(w, vec!["Option --=x is not supported"]);
    }

    #[test]
    fn long_argument_rules() {
        let (_, w, _) = parse(&["--create=1"]);
        assert_eq!(w, vec!["Option --create does not allow an argument"]);
        let (_, w, _) = parse(&["--file"]);
        assert_eq!(w, vec!["Option --file requires an argument"]);
        let (_, w, _) = parse(&["-f"]);
        assert_eq!(w, vec!["Option -f requires an argument"]);
        let (_, w, _) = parse(&["-b"]);
        assert_eq!(w, vec!["Option -b requires an argument"]);
        // Unknown short option: '?' without a diagnostic.
        let (o, w, _) = parse(&["-Q"]);
        assert_eq!(o, vec![(b'?' as i32, None)]);
        assert!(w.is_empty());
    }

    #[test]
    fn dash_w_long_convention() {
        let (o, _, _) = parse(&["-W", "format=ustar", "-Wcreate"]);
        assert_eq!(
            o,
            vec![(OPTION_FORMAT, Some("ustar".into())), (b'c' as i32, None)]
        );
        let (o, w, _) = parse(&["-W", "bogus"]);
        assert_eq!(o, vec![(b'?' as i32, None)]);
        assert_eq!(w, vec!["Option -W bogus is not supported"]);
        let (_, w, _) = parse(&["-W", "create=1"]);
        assert_eq!(w, vec!["Option -W create does not allow an argument"]);
    }

    #[test]
    fn every_long_option_resolves_exactly() {
        for o in TAR_LONGOPTS {
            let arg = if o.required {
                format!("--{}=v", o.name)
            } else {
                format!("--{}", o.name)
            };
            let (r, w, _) = parse(&[arg.as_str()]);
            assert!(w.is_empty(), "{}: {:?}", o.name, w);
            assert_eq!(r[0].0, o.equivalent, "{}", o.name);
        }
    }
}
