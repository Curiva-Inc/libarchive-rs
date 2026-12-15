//! `lafe_line_reader`: line-by-line reading of `-T` / `-X` style list files.
//!
//! C: libarchive/libarchive_fe/line_reader.c

use std::fs::File;
use std::io::Read;

pub struct LineReader {
    f: Option<Box<dyn Read>>,
    pathname: String,
    buf: Vec<u8>,
    pos: usize,
    null_separator: bool,
}

impl LineReader {
    /// `lafe_line_reader(pathname, nullSeparator)`; `"-"` reads stdin. Exits on open failure
    /// with `Couldn't open %s`.
    pub fn new(pathname: &str, null_separator: bool) -> LineReader {
        // C: libarchive/libarchive_fe/line_reader.c:38
        let f: Box<dyn Read> = if pathname == "-" {
            Box::new(std::io::stdin())
        } else {
            match File::open(pathname) {
                Ok(f) => Box::new(f),
                Err(e) => crate::lafe_errc!(
                    1,
                    e.raw_os_error().unwrap_or(0),
                    "Couldn't open {}",
                    pathname
                ),
            }
        };
        LineReader {
            f: Some(f),
            pathname: pathname.to_string(),
            buf: Vec::new(),
            pos: 0,
            null_separator,
        }
    }

    fn is_sep(&self, b: u8) -> bool {
        // strcspn(line_end, "\r\n") also stops at an embedded NUL.
        b == 0 || (!self.null_separator && (b == b'\r' || b == b'\n'))
    }

    /// `lafe_line_reader_next`: the next line (no terminator), or `None` at end of input.
    /// Empty lines are skipped unless the separator is NUL.
    pub fn next_line(&mut self) -> Option<Vec<u8>> {
        // C: libarchive/libarchive_fe/line_reader.c:84
        loop {
            // A complete line already in the buffer?
            while let Some(i) = self.buf[self.pos..].iter().position(|&b| self.is_sep(b)) {
                let line = self.buf[self.pos..self.pos + i].to_vec();
                self.pos += i + 1;
                if self.null_separator || !line.is_empty() {
                    return Some(line);
                }
            }
            // End of file: final unterminated data.
            if self.f.is_none() {
                if self.pos >= self.buf.len() {
                    return None;
                }
                let line = self.buf[self.pos..].to_vec();
                self.pos = self.buf.len();
                return Some(line);
            }
            // Partial line: compact, then read more.
            self.buf.drain(..self.pos);
            self.pos = 0;
            let mut chunk = [0u8; 8192];
            let n = loop {
                match self.f.as_mut().unwrap().read(&mut chunk) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => crate::lafe_errc!(
                        1,
                        e.raw_os_error().unwrap_or(0),
                        "Can't read {}",
                        self.pathname
                    ),
                }
            };
            self.buf.extend_from_slice(&chunk[..n]);
            if n == 0 {
                self.f = None;
            }
        }
    }
}
