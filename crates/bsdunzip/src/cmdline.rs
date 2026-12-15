//! `bsdunzip_getopt`: the tool's own getopt-alike (long options, abbreviations).
//!
//! C: libarchive/unzip/cmdline.c

use libarchive_fe::lafe_warnc;

/// `OPTION_NONE` / `OPTION_VERSION` (bsdunzip.h).
pub const OPTION_NONE: i32 = 0;
pub const OPTION_VERSION: i32 = 1;

// C: libarchive/unzip/cmdline.c:29
const SHORT_OPTIONS: &[u8] = b"aCcd:fI:jLlnO:opP:qtuvx:yZ:";

struct BsdunzipOption {
    name: &'static [u8],
    required: bool,
    equivalent: i32,
}

// C: libarchive/unzip/cmdline.c:41
const BSDUNZIP_LONGOPTS: &[BsdunzipOption] = &[BsdunzipOption {
    name: b"version",
    required: false,
    equivalent: OPTION_VERSION,
}];

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    NextWord,
    Short,
    Long,
}

/// `struct bsdunzip`: option parser state plus the remaining argv.
pub struct Bsdunzip {
    state: State,
    /// Current word being parsed (`getopt_word`), as a byte string.
    word: Vec<u8>,
    /// Index into `argv` of the next unparsed word (the C advances `argv` itself).
    pub pos: usize,
    /// `bsdunzip_optind`: number of argv words consumed, counting argv[0].
    pub optind: usize,
    pub argv: Vec<Vec<u8>>,
    /// `argument` of the last option parsed.
    pub argument: Option<Vec<u8>>,
}

impl Bsdunzip {
    pub fn new(argv: Vec<Vec<u8>>) -> Bsdunzip {
        Bsdunzip {
            state: State::Start,
            word: Vec::new(),
            pos: 0,
            optind: 1,
            argv,
            argument: None,
        }
    }

    /// The remaining (non-option) arguments (`*bsdunzip->argv` onwards).
    #[cfg(test)]
    pub fn rest(&self) -> &[Vec<u8>] {
        &self.argv[self.pos.min(self.argv.len())..]
    }

    fn peek(&self) -> Option<&Vec<u8>> {
        self.argv.get(self.pos)
    }

    /// `bsdunzip_getopt`: next option code, `-1` at the end of the options, `'?'` on error.
    pub fn getopt(&mut self) -> i32 {
        // C: libarchive/unzip/cmdline.c:60
        loop {
            let long_prefix: &str = "--";
            let mut opt: i32 = OPTION_NONE;
            let mut required = false;
            self.argument = None;

            // First time through, initialize everything.
            if self.state == State::Start {
                // Skip program name.
                self.pos += 1;
                if self.peek().is_none() {
                    return -1;
                }
                self.state = State::NextWord;
            }

            // We're ready to look at the next word in argv.
            if self.state == State::NextWord {
                let Some(w) = self.peek() else {
                    return -1;
                };
                // Doesn't start with '-', so no more options.
                if w.first() != Some(&b'-') {
                    return -1;
                }
                // "--" marks end of options; consume it and return.
                if w.as_slice() == b"--" {
                    self.pos += 1;
                    self.optind += 1;
                    return -1;
                }
                // Get next word for parsing.
                let mut word = w.clone();
                self.pos += 1;
                self.optind += 1;
                // word[1] may be the NUL terminator in C.
                if word.get(1) == Some(&b'-') {
                    self.state = State::Long;
                    word.drain(..2);
                } else {
                    self.state = State::Short;
                    word.drain(..1);
                }
                self.word = word;
            }

            // We're parsing a group of POSIX-style single-character options.
            if self.state == State::Short {
                // Peel next option off of a group of short options.
                if self.word.is_empty() {
                    // End of this group; recurse to get next option.
                    self.state = State::NextWord;
                    continue;
                }
                let o = self.word.remove(0);
                opt = o as i32;
                // Does this option take an argument?
                let Some(i) = SHORT_OPTIONS.iter().position(|&c| c == o) else {
                    return b'?' as i32;
                };
                if SHORT_OPTIONS.get(i + 1) == Some(&b':') {
                    required = true;
                }
                // If it takes an argument, parse that.
                if required {
                    // If arg is run-in, the word already holds it; else pick up the next word.
                    if self.word.is_empty() {
                        match self.peek() {
                            None => {
                                lafe_warnc!(0, "Option -{} requires an argument", o as char);
                                return b'?' as i32;
                            }
                            Some(w) => {
                                self.word = w.clone();
                                self.pos += 1;
                                self.optind += 1;
                            }
                        }
                    }
                    self.state = State::NextWord;
                    self.argument = Some(self.word.clone());
                }
            }

            // We're reading a long option, including -W long=arg convention.
            if self.state == State::Long {
                // After this long option, we'll be starting a new word.
                self.state = State::NextWord;

                // Option name ends at '=' if there is one.
                let word = self.word.clone();
                // C strings end at the first NUL; argv words never contain one.
                let optlength = match word.iter().position(|&c| c == b'=') {
                    Some(p) => {
                        self.argument = Some(word[p + 1..].to_vec());
                        p
                    }
                    None => word.len(),
                };

                // Search the table for an unambiguous match.
                let mut matched: Option<&BsdunzipOption> = None;
                let mut match2: Option<&BsdunzipOption> = None;
                for popt in BSDUNZIP_LONGOPTS {
                    // Short-circuit if first chars don't match.
                    if popt.name.first() != word.first() {
                        continue;
                    }
                    // If option is a prefix of name in table, record it.
                    if popt.name.starts_with(&word[..optlength]) {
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
                let Some(m) = matched else {
                    lafe_warnc!(
                        0,
                        "Option {}{} is not supported",
                        long_prefix,
                        String::from_utf8_lossy(&word)
                    );
                    return b'?' as i32;
                };
                if let Some(m2) = match2 {
                    lafe_warnc!(
                        0,
                        "Ambiguous option {}{} (matches --{} and --{})",
                        long_prefix,
                        String::from_utf8_lossy(&word),
                        String::from_utf8_lossy(m.name),
                        String::from_utf8_lossy(m2.name)
                    );
                    return b'?' as i32;
                }

                // We've found a unique match; does it need an argument?
                if m.required {
                    // Argument required: get next word if necessary.
                    if self.argument.is_none() {
                        match self.peek() {
                            None => {
                                lafe_warnc!(
                                    0,
                                    "Option {}{} requires an argument",
                                    long_prefix,
                                    String::from_utf8_lossy(m.name)
                                );
                                return b'?' as i32;
                            }
                            Some(w) => {
                                self.argument = Some(w.clone());
                                self.pos += 1;
                                self.optind += 1;
                            }
                        }
                    }
                } else if self.argument.is_some() {
                    // Argument forbidden: fail if there is one.
                    lafe_warnc!(
                        0,
                        "Option {}{} does not allow an argument",
                        long_prefix,
                        String::from_utf8_lossy(m.name)
                    );
                    return b'?' as i32;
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

    /// (option codes, arguments, optind, remaining words)
    fn parse(args: &[&str]) -> (Vec<i32>, Vec<Option<String>>, usize, Vec<String>) {
        let mut argv: Vec<Vec<u8>> = vec![b"bsdunzip".to_vec()];
        argv.extend(args.iter().map(|a| a.as_bytes().to_vec()));
        let mut b = Bsdunzip::new(argv);
        let (mut codes, mut args_) = (Vec::new(), Vec::new());
        loop {
            let c = b.getopt();
            if c == -1 {
                break;
            }
            codes.push(c);
            args_.push(
                b.argument
                    .as_ref()
                    .map(|a| String::from_utf8_lossy(a).into_owned()),
            );
        }
        let rest = b
            .rest()
            .iter()
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        (codes, args_, b.optind, rest)
    }

    const Q: i32 = b'?' as i32;

    #[test]
    #[allow(clippy::type_complexity)]
    fn table() {
        let c = |s: &str| s.as_bytes()[0] as i32;
        let cases: Vec<(&[&str], Vec<i32>, Vec<Option<&str>>, usize, Vec<&str>)> = vec![
            (&[], vec![], vec![], 1, vec![]),
            (&["a.zip"], vec![], vec![], 1, vec!["a.zip"]),
            (&["-l", "a.zip"], vec![c("l")], vec![None], 2, vec!["a.zip"]),
            (
                &["-lv", "a.zip"],
                vec![c("l"), c("v")],
                vec![None, None],
                2,
                vec!["a.zip"],
            ),
            (
                &["-d", "out", "a.zip"],
                vec![c("d")],
                vec![Some("out")],
                3,
                vec!["a.zip"],
            ),
            (
                &["-dout", "a.zip"],
                vec![c("d")],
                vec![Some("out")],
                2,
                vec!["a.zip"],
            ),
            (
                &["-Z1", "a.zip"],
                vec![c("Z")],
                vec![Some("1")],
                2,
                vec!["a.zip"],
            ),
            (&["-Z", "1"], vec![c("Z")], vec![Some("1")], 3, vec![]),
            (
                &["-lx", "p", "a.zip"],
                vec![c("l"), c("x")],
                vec![None, Some("p")],
                3,
                vec!["a.zip"],
            ),
            (&["--version"], vec![OPTION_VERSION], vec![None], 2, vec![]),
            (&["--v"], vec![OPTION_VERSION], vec![None], 2, vec![]),
            (&["--", "-l"], vec![], vec![], 2, vec!["-l"]),
            (&["a.zip", "-l"], vec![], vec![], 1, vec!["a.zip", "-l"]),
            (&["-d"], vec![Q], vec![None], 2, vec![]),
            (&["-z"], vec![Q], vec![None], 2, vec![]),
            (&["--bogus"], vec![Q], vec![None], 2, vec![]),
            (&["--version=1"], vec![Q], vec![Some("1")], 2, vec![]),
            (&["-"], vec![], vec![], 2, vec![]),
            (&["-", "a.zip"], vec![], vec![], 2, vec!["a.zip"]),
        ];
        for (args, codes, optargs, optind, rest) in cases {
            let (gc, ga, go, gr) = parse(args);
            assert_eq!(gc, codes, "codes for {args:?}");
            let want: Vec<Option<String>> =
                optargs.iter().map(|o| o.map(|s| s.to_string())).collect();
            assert_eq!(ga, want, "arguments for {args:?}");
            assert_eq!(go, optind, "optind for {args:?}");
            assert_eq!(gr, rest, "rest for {args:?}");
        }
    }
}
