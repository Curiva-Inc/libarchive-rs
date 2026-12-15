//! Command-line splitting used by the program filters.
//!
//! C: libarchive/archive_cmdline.c, archive_cmdline_private.h.

/// `ARCHIVE_FAILED`
const ARCHIVE_FAILED: i32 = -25;

/// A parsed command line: the program path and its `argv` (without the
/// terminating NULL; `argv[0]` is the basename of `path`).
// C: libarchive/archive_cmdline_private.h (struct archive_cmdline)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArchiveCmdline {
    pub path: Option<Vec<u8>>,
    pub argv: Vec<Vec<u8>>,
}

/// The few `struct archive_string` operations the splitter needs.  The model
/// keeps the C semantics that matter: `archive_string_empty()` only resets the
/// length and leaves the old bytes (and their NUL) in the buffer, so a C
/// string read from an empty `archive_string` yields the *previous* contents
/// (an upstream quirk: `cmd "" x` makes an empty argument repeat the previous
/// one).  It is reproduced on purpose.
#[derive(Default)]
struct AStr {
    /// Buffer; always NUL-terminated at `len` once anything was appended.
    data: Vec<u8>,
    len: usize,
}

impl AStr {
    /// `archive_string_empty`
    fn empty(&mut self) {
        self.len = 0;
    }
    /// `archive_strappend_char`
    fn push(&mut self, c: u8) {
        if self.data.len() < self.len + 2 {
            self.data.resize(self.len + 2, 0);
        }
        self.data[self.len] = c;
        self.len += 1;
        self.data[self.len] = 0;
    }
    /// `archive_strlen`
    fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// `as.s` read as a C string (empty for a never-written string, where
    /// the C would dereference NULL; unreachable for a non-empty path).
    fn cstr(&self) -> &[u8] {
        let n = self
            .data
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.data.len());
        &self.data[..n]
    }
}

/// Byte at `i`, NUL past the end (C-string view).
#[inline]
fn at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

// C: libarchive/archive_cmdline.c:44 (extract_quotation)
fn extract_quotation(out: &mut AStr, p: &[u8]) -> Result<usize, i32> {
    let mut s = 1usize;
    while at(p, s) != 0 {
        if at(p, s) == b'\\' {
            if at(p, s + 1) != 0 {
                out.push(p[s + 1]);
                s += 2;
            } else {
                s += 1;
            }
        } else if at(p, s) == b'"' {
            break;
        } else {
            out.push(p[s]);
            s += 1;
        }
    }
    if at(p, s) != b'"' {
        return Err(ARCHIVE_FAILED); // Invalid sequence.
    }
    Ok(s + 1)
}

// C: libarchive/archive_cmdline.c:67 (get_argument)
fn get_argument(out: &mut AStr, p: &[u8]) -> Result<usize, i32> {
    let mut s = 0usize;
    out.empty();

    // Skip beginning space characters.
    while at(p, s) == b' ' {
        s += 1;
    }
    // Copy non-space characters.
    while at(p, s) != 0 && at(p, s) != b' ' {
        if at(p, s) == b'\\' {
            if at(p, s + 1) != 0 {
                out.push(p[s + 1]);
                s += 2;
            } else {
                s += 1; // Ignore this character.
                break;
            }
        } else if at(p, s) == b'"' {
            let q = extract_quotation(out, &p[s..])?;
            s += q;
        } else {
            out.push(p[s]);
            s += 1;
        }
    }
    Ok(s)
}

impl ArchiveCmdline {
    /// `__archive_cmdline_allocate`
    // C: libarchive/archive_cmdline.c:195
    pub fn new() -> Self {
        Self::default()
    }

    /// Set up command line arguments from `cmd` (a C string: parsing stops at
    /// the first NUL).  Returns `Ok(())` for `ARCHIVE_OK`, or the `ARCHIVE_*`
    /// error code (`ARCHIVE_FAILED` for a missing closing `"` or an empty
    /// command line).
    // C: libarchive/archive_cmdline.c:103 (__archive_cmdline_parse)
    pub fn parse(&mut self, cmd: &[u8]) -> Result<(), i32> {
        let mut cmd = match cmd.iter().position(|&c| c == 0) {
            Some(n) => &cmd[..n],
            None => cmd,
        };
        let mut as_ = AStr::default();

        // Get first argument as a command path.
        let al = get_argument(&mut as_, cmd)?;
        if as_.is_empty() {
            return Err(ARCHIVE_FAILED); // An empty command path.
        }
        let path = as_.cstr().to_vec();
        let base = match path.iter().rposition(|&c| c == b'/') {
            Some(n) => &path[n + 1..],
            None => &path[..],
        };
        self.add_arg_after_path(&path, base);
        cmd = &cmd[al..];

        loop {
            let al = get_argument(&mut as_, cmd)?;
            if al == 0 {
                break;
            }
            cmd = &cmd[al..];
            if as_.is_empty() && at(cmd, 0) == 0 {
                break;
            }
            let a = as_.cstr().to_vec();
            self.add_arg(&a)?;
        }
        Ok(())
    }

    fn add_arg_after_path(&mut self, path: &[u8], base: &[u8]) {
        self.path = Some(path.to_vec());
        self.argv.push(base.to_vec());
    }

    // C: libarchive/archive_cmdline.c:170 (cmdline_add_arg)
    fn add_arg(&mut self, arg: &[u8]) -> Result<(), i32> {
        if self.path.is_none() {
            return Err(ARCHIVE_FAILED);
        }
        self.argv.push(arg.to_vec());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits() {
        let mut c = ArchiveCmdline::new();
        c.parse(b"/usr/bin/gzip -9 \"a b\" c\\ d").unwrap();
        assert_eq!(c.path.as_deref(), Some(&b"/usr/bin/gzip"[..]));
        assert_eq!(
            c.argv,
            vec![
                b"gzip".to_vec(),
                b"-9".to_vec(),
                b"a b".to_vec(),
                b"c d".to_vec()
            ]
        );
        let mut c = ArchiveCmdline::new();
        assert_eq!(c.parse(b"x \"unterminated"), Err(ARCHIVE_FAILED));
        let mut c = ArchiveCmdline::new();
        assert_eq!(c.parse(b"   "), Err(ARCHIVE_FAILED));
    }
}
