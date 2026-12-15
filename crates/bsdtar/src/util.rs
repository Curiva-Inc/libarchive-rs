//! Helpers shared by the bsdtar modes: safe printing, `-C` handling, pathname edits, `yes()`,
//! the verbose listing.
//!
//! C: tar/util.c

use crate::bsdtar::*;
use crate::subst::apply_substitution;
use crate::sys;
use archive::entry::{Entry, AE_IFBLK, AE_IFCHR};
use libarchive_fe::err::strerror;
use libarchive_fe::{lafe_errc, lafe_warnc};
use std::io::{Read, Write};
use std::os::fd::AsFd;

/// The two `FILE *` streams bsdtar writes to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stream {
    Stdout,
    Stderr,
}

/// `fwrite` to `out`; errors are ignored like the unchecked `fprintf` of the C.
pub fn out_write(out: Stream, b: &[u8]) {
    match out {
        Stream::Stdout => {
            let _ = std::io::stdout().lock().write_all(b);
        }
        Stream::Stderr => {
            let _ = std::io::stderr().lock().write_all(b);
        }
    }
}

/// `fflush(out)`.
pub fn out_flush(out: Stream) {
    match out {
        Stream::Stdout => {
            let _ = std::io::stdout().lock().flush();
        }
        Stream::Stderr => {
            let _ = std::io::stderr().lock().flush();
        }
    }
}

/// `archive_error_string(bsdtar->matching)` (NULL shown as glibc prints it).
pub fn match_err(m: &std::cell::RefCell<libarchive_fe::api::ArchiveMatch>) -> String {
    or_null(m.borrow().archive.error_string()).to_string()
}

/// The numeric `ARCHIVE_*` value of a status (the C code compares them as ints).
pub fn si(s: archive::Status) -> i32 {
    s as i32
}

/// Concatenate byte-string pieces (the `%s` formatting of the C).
pub fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// A possibly-NULL C string as glibc's `printf("%s")` shows it.
pub fn or_null(s: Option<&str>) -> &str {
    s.unwrap_or("(null)")
}

/// `strtol(s, &end, 10)`: returns the value (saturating like `LONG_MIN/LONG_MAX`) and the number
/// of bytes consumed (0 when no conversion was performed).
pub fn strtol10(s: &[u8]) -> (i64, usize) {
    let mut i = 0;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let digits_start = i;
    let mut v: i128 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        v = (v * 10 + (s[i] - b'0') as i128).min(i64::MAX as i128 + 1);
        i += 1;
    }
    if i == digits_start {
        return (0, 0);
    }
    let v = if neg { -v } else { v };
    (v.clamp(i64::MIN as i128, i64::MAX as i128) as i64, i)
}

/// Print a string, taking care with any non-printable characters.
///
/// C: tar/util.c:60 (`safe_fprintf`); the caller formats the string, this function only expands
/// unprintable characters, using the process locale (`mbtowc`/`iswprint`) like the C.
pub fn safe_fprintf(out: Stream, s: &[u8]) {
    // The formatted string ends at the first NUL, as in the C buffer.
    let s = match s.iter().position(|&b| b == 0) {
        Some(i) => &s[..i],
        None => s,
    };
    // Note: mbtowc() has a cleaner API, but mbtowc() seems a bit more portable.
    if !sys::mbtowc_reset() {
        return;
    }
    // Write data, expanding unprintable characters.
    let mut buf: Vec<u8> = Vec::with_capacity(s.len());
    let mut length = s.len();
    let mut i = 0;
    let mut try_wc = true;
    while i < s.len() {
        // Convert to wide char, test if the wide char is printable in the current locale.
        let conv = if try_wc {
            sys::mbtowc_printable(&s[i..], length)
        } else {
            None
        };
        if let Some((n, printable)) = conv {
            length = length.saturating_sub(n);
            if printable {
                // Printable, copy the bytes through.
                buf.extend_from_slice(&s[i..i + n]);
                i += n;
            } else {
                // Not printable, format the bytes.
                for _ in 0..n {
                    bsdtar_expand_char(&mut buf, s[i]);
                    i += 1;
                }
            }
        } else {
            // After any conversion failure, don't bother trying to convert the rest.
            bsdtar_expand_char(&mut buf, s[i]);
            i += 1;
            try_wc = false;
        }
    }
    out_write(out, &buf);
}

/// Render an arbitrary sequence of bytes into printable ASCII characters.
// C: tar/util.c:176
fn bsdtar_expand_char(buff: &mut Vec<u8>, c: u8) {
    if (0x20..0x7f).contains(&c) && c != b'\\' {
        buff.push(c);
    } else {
        buff.push(b'\\');
        match c {
            0x07 => buff.push(b'a'),
            0x08 => buff.push(b'b'),
            0x0c => buff.push(b'f'),
            b'\n' => buff.push(b'n'),
            b'\r' => buff.push(b'r'),
            b'\t' => buff.push(b't'),
            0x0b => buff.push(b'v'),
            b'\\' => buff.push(b'\\'),
            _ => buff.extend_from_slice(format!("{:03o}", c).as_bytes()),
        }
    }
}

/// `yes(fmt, ...)`: ask on stderr, read the answer from stderr.  `prompt` is the formatted text.
pub fn yes(prompt: &[u8]) -> bool {
    // C: tar/util.c:208
    out_write(Stream::Stderr, prompt);
    out_write(Stream::Stderr, b" (y/N)? ");
    out_flush(Stream::Stderr);

    // read(2, buff, sizeof(buff) - 1): stderr is read through a duplicate of fd 2.
    let mut buff = [0u8; 31];
    let l = match std::io::stderr()
        .as_fd()
        .try_clone_to_owned()
        .map(std::fs::File::from)
        .and_then(|mut f| f.read(&mut buff))
    {
        Ok(l) => l,
        Err(_) => {
            out_write(Stream::Stderr, b"Keyboard read failed\n");
            libarchive_fe::err::exit(1);
        }
    };
    if l == 0 {
        return false;
    }
    for &c in &buff[..l] {
        if c == b' ' || (0x09..=0x0d).contains(&c) {
            continue;
        }
        return matches!(c, b'y' | b'Y');
    }
    false
}

impl Bsdtar {
    /// The logic here for -C <dir> attempts to avoid chdir() as long as possible.
    ///
    /// `set_chdir` records a "pending" chdir request and combines multiple requests; `do_chdir`
    /// executes it.
    // C: tar/util.c:289
    pub fn set_chdir(&mut self, newdir: &[u8]) {
        if newdir.first() == Some(&b'/') {
            /* The -C /foo -C /bar case; dump first one. */
            self.pending_chdir = None;
        }
        match self.pending_chdir.take() {
            None => {
                /* Easy case: no previously-saved dir. */
                self.pending_chdir = Some(newdir.to_vec());
            }
            Some(mut old) => {
                /* The -C /foo -C bar case; concatenate */
                if old.last() == Some(&b'/') {
                    old.pop();
                }
                old.push(b'/');
                old.extend_from_slice(newdir);
                self.pending_chdir = Some(old);
            }
        }
    }

    /// `do_chdir`: execute the pending chdir, if any.
    pub fn do_chdir(&mut self) {
        // C: tar/util.c:330
        let dir = match self.pending_chdir.take() {
            None => return,
            Some(d) => d,
        };
        use std::os::unix::ffi::OsStrExt;
        if std::env::set_current_dir(std::ffi::OsStr::from_bytes(&dir)).is_err() {
            lafe_errc!(
                1,
                0,
                "could not chdir to '{}'",
                String::from_utf8_lossy(&dir)
            );
        }
    }

    fn warn_strip_leading_char(&mut self, c: u8) {
        // C: tar/util.c:385
        if !self.warned_lead_slash {
            lafe_warnc!(0, "Removing leading '{}' from member names", c as char);
            self.warned_lead_slash = true;
        }
    }

    fn warn_strip_drive_letter(&mut self) {
        // C: tar/util.c:396
        if !self.warned_lead_slash {
            lafe_warnc!(0, "Removing leading drive letter from member names");
            self.warned_lead_slash = true;
        }
    }

    /// Convert absolute path to non-absolute path by skipping leading absolute path prefixes.
    /// Returns the offset into `p` of the first kept byte.
    // C: tar/util.c:411
    fn strip_absolute_path(&mut self, p: &[u8]) -> usize {
        let at = |i: usize| p.get(i).copied().unwrap_or(0);
        let mut pi = 0usize;
        /* Remove leading "//./" or "//?/" or "//?/UNC/" (absolute path prefixes used by
         * Windows API) */
        if (at(0) == b'/' || at(0) == b'\\')
            && (at(1) == b'/' || at(1) == b'\\')
            && (at(2) == b'.' || at(2) == b'?')
            && (at(3) == b'/' || at(3) == b'\\')
        {
            if at(2) == b'?'
                && (at(4) == b'U' || at(4) == b'u')
                && (at(5) == b'N' || at(5) == b'n')
                && (at(6) == b'C' || at(6) == b'c')
                && (at(7) == b'/' || at(7) == b'\\')
            {
                pi += 8;
            } else {
                pi += 4;
            }
            self.warn_strip_drive_letter();
        }

        /* Remove multiple leading slashes and Windows drive letters. */
        loop {
            let rp = pi;
            if (at(pi).is_ascii_lowercase() || at(pi).is_ascii_uppercase()) && at(pi + 1) == b':' {
                pi += 2;
                self.warn_strip_drive_letter();
            }

            /* Remove leading "/../", "/./", "//", etc. */
            while at(pi) == b'/' || at(pi) == b'\\' {
                if at(pi + 1) == b'.'
                    && at(pi + 2) == b'.'
                    && (at(pi + 3) == b'/' || at(pi + 3) == b'\\')
                {
                    pi += 3; /* Remove "/..", leave "/" for next pass. */
                } else if at(pi + 1) == b'.' && (at(pi + 2) == b'/' || at(pi + 2) == b'\\') {
                    pi += 2; /* Remove "/.", leave "/" for next pass. */
                } else {
                    pi += 1; /* Remove "/". */
                }
                self.warn_strip_leading_char(at(rp));
            }
            if rp == pi {
                break;
            }
        }
        pi
    }

    /// Handle --strip-components and any future path-rewriting options.
    /// Returns non-zero if the pathname should not be extracted.
    ///
    /// Note: The rewrites are applied uniformly to pathnames and hardlink names but not to
    /// symlink bodies.  This is deliberate.
    // C: tar/util.c:487
    pub fn edit_pathname(&mut self, entry: &mut Entry) -> i32 {
        let name0: Vec<u8> = entry.pathname().unwrap_or(b"").to_vec();
        // `name`/`hardlinkname` are slices of these buffers; pointer identity with the original
        // buffer is what the C compares (`name != original_name`).
        let mut name_buf = name0;
        let mut hl_buf: Option<Vec<u8>> = entry.hardlink().map(|h| h.to_vec());

        // Apply user-specified substitution to pathname.
        if self.substitution.is_some() {
            let (r, subst_name) = apply_substitution(&self.substitution, &name_buf, false, false);
            if r == -1 {
                lafe_warnc!(0, "Invalid substitution, skipping entry");
                return 1;
            }
            if r == 1 {
                let subst_name = subst_name.unwrap_or_default();
                entry.copy_pathname(subst_name.as_slice());
                if subst_name.is_empty() {
                    return -1;
                }
                name_buf = entry.pathname().unwrap_or(b"").to_vec();
            }

            // Apply user-specified substitution to hardlink target.
            if let Some(hl) = hl_buf.clone() {
                let (r, subst_name) = apply_substitution(&self.substitution, &hl, false, true);
                if r == -1 {
                    lafe_warnc!(0, "Invalid substitution, skipping entry");
                    return 1;
                }
                if r == 1 {
                    entry.copy_hardlink(subst_name.unwrap_or_default().as_slice());
                }
                hl_buf = entry.hardlink().map(|h| h.to_vec());
            }

            // Apply user-specified substitution to symlink body.
            if let Some(sl) = entry.symlink().map(|s| s.to_vec()) {
                let (r, subst_name) = apply_substitution(&self.substitution, &sl, true, false);
                if r == -1 {
                    lafe_warnc!(0, "Invalid substitution, skipping entry");
                    return 1;
                }
                if r == 1 {
                    entry.copy_symlink(subst_name.unwrap_or_default().as_slice());
                }
            }
        }

        const DOT: &[u8] = b".";
        let original_name: *const u8 = name_buf.as_ptr();
        let original_hl: Option<*const u8> = hl_buf.as_ref().map(|h| h.as_ptr());
        let mut name: &[u8] = &name_buf;
        let mut hardlinkname: Option<&[u8]> = hl_buf.as_deref();

        // Strip leading dir names as per --strip-components option.
        if self.strip_components > 0 {
            match strip_components(name, self.strip_components) {
                None => return 1,
                Some(off) => name = &name[off..],
            }
            if let Some(h) = hardlinkname {
                match strip_components(h, self.strip_components) {
                    None => return 1,
                    Some(off) => hardlinkname = Some(&h[off..]),
                }
            }
        }

        let mut dot_name = false;
        if self.flags & OPTFLAG_ABSOLUTE_PATHS == 0 {
            // By default, don't write or restore absolute pathnames.
            let off = self.strip_absolute_path(name);
            name = &name[off..];
            if name.is_empty() {
                name = DOT;
                dot_name = true;
            }

            if let Some(h) = hardlinkname {
                let off = self.strip_absolute_path(h);
                let h = &h[off..];
                if h.is_empty() {
                    return 1;
                }
                hardlinkname = Some(h);
            }
        } else {
            // Strip redundant leading '/' characters.
            while name.first() == Some(&b'/') && name.get(1) == Some(&b'/') {
                name = &name[1..];
            }
        }

        // Replace name in archive_entry.
        if dot_name || name.as_ptr() != original_name {
            entry.copy_pathname(name);
        }
        if let Some(h) = hardlinkname {
            if Some(h.as_ptr()) != original_hl {
                entry.copy_hardlink(h);
            }
        }
        0
    }

    /// Apply --mtime and --clamp-mtime options.
    // C: tar/util.c:621
    pub fn edit_mtime(&self, entry: &mut Entry) {
        if !self.has_mtime {
            return;
        }
        let entry_mtime = entry.mtime();
        if !self.clamp_mtime || entry_mtime > self.mtime {
            entry.set_mtime(self.mtime, 0);
        }
    }

    /// Display information about the current file.
    ///
    /// The format here roughly duplicates the output of 'ls -l'.
    // C: tar/util.c:700
    pub fn list_item_verbose(&mut self, out: Stream, entry: &Entry) {
        use std::sync::atomic::{AtomicI64, Ordering};
        static NOW: AtomicI64 = AtomicI64::new(0);
        let mut o: Vec<u8> = Vec::new();

        // We avoid collecting the entire list in memory at once by listing things as we see
        // them.  However, that also means we can't just pre-compute the field widths.
        if self.u_width == 0 {
            self.u_width = 6;
            self.gs_width = 13;
        }
        let mut now = NOW.load(Ordering::Relaxed);
        if now == 0 {
            now = sys::now();
            NOW.store(now, Ordering::Relaxed);
        }
        o.extend_from_slice(&entry.to_strmode());
        o.extend_from_slice(format!(" {} ", entry.nlink()).as_bytes());

        // Use uname if it's present, else uid.
        let p: Vec<u8> = match entry.uname() {
            Some(u) if !u.is_empty() => u.to_vec(),
            _ => format!("{} ", entry.uid() as u64).into_bytes(),
        };
        let w = p.len();
        if w > self.u_width {
            self.u_width = w;
        }
        o.extend_from_slice(&p);
        for _ in w..self.u_width {
            o.push(b' ');
        }
        o.push(b' ');

        // Use gname if it's present, else gid.
        let w;
        match entry.gname() {
            Some(g) if !g.is_empty() => {
                o.extend_from_slice(g);
                w = g.len();
            }
            _ => {
                let t = format!("{}", entry.gid() as u64);
                w = t.len();
                o.extend_from_slice(t.as_bytes());
            }
        }

        // Print device number or file size, right-aligned so as to make total width of group
        // and devnum/filesize fields be gs_width.  If gs_width is too small, grow it.
        let tmp: String = if entry.filetype() == AE_IFCHR || entry.filetype() == AE_IFBLK {
            format!("{},{}", entry.rdevmajor(), entry.rdevminor())
        } else {
            tar_i64toa(entry.size())
        };
        if w + tmp.len() >= self.gs_width {
            self.gs_width = w + tmp.len() + 1;
        }
        let width = self.gs_width - w;
        o.extend_from_slice(format!("{:>width$}", tmp, width = width).as_bytes());

        // Format the time using 'ls -l' conventions.
        let tim = entry.mtime();
        const HALF_YEAR: i64 = 365 * 86400 / 2;
        let fmt = if tim < now - HALF_YEAR || tim > now + HALF_YEAR {
            if self.day_first {
                "%e %b  %Y"
            } else {
                "%b %e  %Y"
            }
        } else if self.day_first {
            "%e %b %H:%M"
        } else {
            "%b %e %H:%M"
        };
        let tmp = sys::strftime_local(tim, fmt).unwrap_or_else(|| "-- -- ----".to_string());
        o.extend_from_slice(format!(" {} ", tmp).as_bytes());
        out_write(out, &o);
        safe_fprintf(out, entry.pathname().unwrap_or(b""));

        // Extra information for links.
        if let Some(h) = entry.hardlink() {
            /* Hard link */
            safe_fprintf(out, &cat(&[b" link to ", h]));
        } else if let Some(s) = entry.symlink() {
            /* Symbolic link */
            safe_fprintf(out, &cat(&[b" -> ", s]));
        }
    }
}

/// Skip as many elements as necessary; returns the offset of the first kept byte, or `None`
/// when the path is too short.
// C: tar/util.c:340
fn strip_components(p: &[u8], elements: i32) -> Option<usize> {
    let mut i = 0usize;
    let mut elements = elements;
    /* Skip as many elements as necessary. */
    while elements > 0 {
        let c = p.get(i).copied().unwrap_or(0);
        i += 1;
        match c {
            b'/' => elements -= 1,
            0 => {
                /* Path is too short, skip it. */
                return None;
            }
            _ => {}
        }
    }

    /* Skip any / characters.  This handles short paths that have additional / termination.
     * This also handles the case where the logic above stops in the middle of a duplicate //
     * sequence (which would otherwise get converted to an absolute path). */
    loop {
        match p.get(i).copied().unwrap_or(0) {
            b'/' => i += 1,
            0 => return None,
            _ => return Some(i),
        }
    }
}

/// It would be nice to just use printf() for formatting large numbers, but the compatibility
/// problems are quite a headache.  Hence the following simple utility function.
// C: tar/util.c:660
pub fn tar_i64toa(n0: i64) -> String {
    n0.to_string()
}

/// Like strcmp(), but try to be a little more aware of the fact that we're comparing two paths.
/// Right now, it just handles leading "./" and trailing '/' specially, so that "a/b/" == "./a/b".
// C: tar/util.c:690
#[allow(dead_code)]
pub fn pathcmp(a: &[u8], b: &[u8]) -> i32 {
    let at = |s: &[u8], i: usize| s.get(i).copied().unwrap_or(0);
    let (mut ai, mut bi) = (0usize, 0usize);
    /* Skip leading './' */
    if at(a, 0) == b'.' && at(a, 1) == b'/' && at(a, 2) != 0 {
        ai += 2;
    }
    if at(b, 0) == b'.' && at(b, 1) == b'/' && at(b, 2) != 0 {
        bi += 2;
    }
    /* Find the first difference, or return (0) if none. */
    while at(a, ai) == at(b, bi) {
        if at(a, ai) == 0 {
            return 0;
        }
        ai += 1;
        bi += 1;
    }
    /* If one ends in '/' and the other one doesn't, they're the same. */
    if at(a, ai) == b'/' && at(a, ai + 1) == 0 && at(b, bi) == 0 {
        return 0;
    }
    if at(a, ai) == 0 && at(b, bi) == b'/' && at(b, bi + 1) == 0 {
        return 0;
    }
    /* They're really different, return the correct sign. */
    at(a, ai) as i32 - at(b, bi) as i32
}

/// `passphrase_callback`: prompt on the terminal.
// C: tar/util.c:726
pub fn passphrase_callback(_a: &mut archive::Archive) -> Option<String> {
    // DEVIATION: the archive API passes the passphrase as `String` (lossy UTF-8).
    libarchive_fe::passphrase::readpassphrase("Enter passphrase:", 1024)
        .map(|p| String::from_utf8_lossy(&p).into_owned())
}

/// `strerror(errno)` text used in diagnostics.
pub fn errstr(code: i32) -> String {
    strerror(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strtol_cases() {
        assert_eq!(strtol10(b"12"), (12, 2));
        assert_eq!(strtol10(b"-3x"), (-3, 2));
        assert_eq!(strtol10(b" +7"), (7, 3));
        assert_eq!(strtol10(b"x"), (0, 0));
        assert_eq!(strtol10(b""), (0, 0));
        assert_eq!(strtol10(b"99999999999999999999").0, i64::MAX);
    }

    #[test]
    fn strip_components_cases() {
        assert_eq!(strip_components(b"a/b/c", 1), Some(2));
        assert_eq!(strip_components(b"a/b/c", 2), Some(4));
        assert_eq!(strip_components(b"a/b/c", 3), None);
        assert_eq!(strip_components(b"a//b", 1), Some(3));
        assert_eq!(strip_components(b"a/", 1), None);
        assert_eq!(strip_components(b"abc", 1), None);
    }

    #[test]
    fn pathcmp_cases() {
        assert_eq!(pathcmp(b"a/b/", b"./a/b"), 0);
        assert_eq!(pathcmp(b"a", b"a"), 0);
        assert!(pathcmp(b"a", b"b") < 0);
        assert!(pathcmp(b"b", b"a") > 0);
    }

    #[test]
    fn expand_char_cases() {
        let mut b = vec![];
        for c in [b'a', b'\\', b'\n', 0x01, 0xe9, b'\t'] {
            bsdtar_expand_char(&mut b, c);
        }
        assert_eq!(b, b"a\\\\\\n\\001\\351\\t");
    }
}
