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

/// Byte at `i`, NUL past the end (C-string view).
#[inline]
fn at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

// C: libarchive/archive_cmdline.c:44 (extract_quotation)
fn extract_quotation(out: &mut Vec<u8>, p: &[u8]) -> Result<usize, i32> {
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
fn get_argument(out: &mut Vec<u8>, p: &[u8]) -> Result<usize, i32> {
    let mut s = 0usize;
    out.clear();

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
        let mut as_ = Vec::new();

        // Get first argument as a command path.
        let al = get_argument(&mut as_, cmd)?;
        if as_.is_empty() {
            return Err(ARCHIVE_FAILED); // An empty command path.
        }
        self.path = Some(as_.clone());
        let base = match as_.iter().rposition(|&c| c == b'/') {
            Some(n) => &as_[n + 1..],
            None => &as_[..],
        };
        self.add_arg(base)?;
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
            self.add_arg(&as_)?;
        }
        Ok(())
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
