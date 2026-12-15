//! Glob-style path matching used by `archive_match` and the tools.
//!
//! C: libarchive/archive_pathmatch.c, archive_pathmatch.h.
//!
//! The C operates on NUL-terminated `char *` / `wchar_t *` strings; here both
//! variants take slices and treat the first NUL (or the end of the slice) as
//! the terminator, so the slice and the C-string forms behave identically.
//!
//! DEVIATION: none in behaviour.  Note that in C, `char` is unsigned on
//! aarch64 and signed on x86; the byte variant mirrors the build target
//! (`CChar`) so that `[a-\xff]` style ranges order bytes exactly as the C
//! compiled for the same target does.  `wchar_t` is a signed 32-bit integer
//! on Linux.

/// Don't anchor at beginning unless the pattern starts with "^".
pub const PATHMATCH_NO_ANCHOR_START: i32 = 1;
/// Don't anchor at end unless the pattern ends with "$".
pub const PATHMATCH_NO_ANCHOR_END: i32 = 2;

/// The C `char` of the target platform (signedness matters for ranges).
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
type CChar = i8;
/// The C `char` of the target platform (signedness matters for ranges).
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
type CChar = u8;

/// One character of a path or pattern.
trait PmChar: Copy + Eq {
    /// Value used for `<`/`<=` comparisons (range matching).
    fn key(self) -> i64;
    fn ascii(c: u8) -> Self;
}

impl PmChar for u8 {
    #[inline]
    fn key(self) -> i64 {
        i64::from(self as CChar)
    }
    #[inline]
    fn ascii(c: u8) -> Self {
        c
    }
}

impl PmChar for i32 {
    #[inline]
    fn key(self) -> i64 {
        i64::from(self)
    }
    #[inline]
    fn ascii(c: u8) -> Self {
        i32::from(c)
    }
}

/// A C-string view: reads past the end yield NUL.
#[inline]
fn at<T: PmChar>(s: &[T], i: usize) -> T {
    if i < s.len() {
        s[i]
    } else {
        T::ascii(0)
    }
}

/// Cut a slice at its first NUL, like a C string.
fn cstr<T: PmChar>(s: &[T]) -> &[T] {
    let nul = T::ascii(0);
    match s.iter().position(|&c| c == nul) {
        Some(n) => &s[..n],
        None => s,
    }
}

/// Check whether a character `c` is matched by a list specification `[...]`
/// (`start..end` is the class body without the brackets).
// C: libarchive/archive_pathmatch.c:53 (pm_list) and :104 (pm_list_w)
fn pm_list<T: PmChar>(s: &[T], start: usize, end: usize, c: T, _flags: i32) -> bool {
    let nul = T::ascii(0);
    let mut p = start;
    let mut range_start = nul;
    let mut next_range_start;
    let mut matched = true;
    let mut nomatch = false;

    // If this is a negated class, return success for nomatch.
    if (at(s, p) == T::ascii(b'!') || at(s, p) == T::ascii(b'^')) && p < end {
        matched = false;
        nomatch = true;
        p += 1;
    }

    while p < end {
        next_range_start = nul;
        let mut fall_default = true;
        if at(s, p) == T::ascii(b'-') {
            fall_default = false;
            // Trailing or initial '-' is not special.
            if range_start == nul || p == end - 1 {
                if at(s, p) == c {
                    return matched;
                }
            } else {
                p += 1;
                let mut range_end = at(s, p);
                if range_end == T::ascii(b'\\') {
                    p += 1;
                    range_end = at(s, p);
                }
                if range_start.key() <= c.key() && c.key() <= range_end.key() {
                    return matched;
                }
            }
        } else if at(s, p) == T::ascii(b'\\') {
            p += 1;
        }
        if fall_default {
            if at(s, p) == c {
                return matched;
            }
            next_range_start = at(s, p); // Possible start of range.
        }
        range_start = next_range_start;
        p += 1;
    }
    nomatch
}

/// If `s` is pointing to "./", ".//", "./././" or the like, skip it.
// C: libarchive/archive_pathmatch.c:154 (pm_slashskip)
fn pm_slashskip<T: PmChar>(s: &[T], mut i: usize) -> usize {
    let (slash, dot, nul) = (T::ascii(b'/'), T::ascii(b'.'), T::ascii(0));
    while at(s, i) == slash
        || (at(s, i) == dot && at(s, i + 1) == slash)
        || (at(s, i) == dot && at(s, i + 1) == nul)
    {
        i += 1;
    }
    i
}

// C: libarchive/archive_pathmatch.c:172 (pm) and :280 (pm_w)
fn pm<T: PmChar>(p: &[T], s: &[T], flags: i32) -> bool {
    let (slash, dot, nul) = (T::ascii(b'/'), T::ascii(b'.'), T::ascii(0));
    let mut pi = 0usize;
    let mut si = 0usize;

    // Ignore leading './', './/', '././', etc.
    if at(s, 0) == dot && at(s, 1) == slash {
        si = pm_slashskip(s, 1);
    }
    if at(p, 0) == dot && at(p, 1) == slash {
        pi = pm_slashskip(p, 1);
    }

    loop {
        let pc = at(p, pi);
        if pc == nul {
            if at(s, si) == slash {
                if flags & PATHMATCH_NO_ANCHOR_END != 0 {
                    return true;
                }
                // "dir" == "dir/" == "dir/."
                si = pm_slashskip(s, si);
            }
            return at(s, si) == nul;
        } else if pc == T::ascii(b'?') {
            // ? always succeeds, unless we hit end of 's'
            if at(s, si) == nul {
                return false;
            }
        } else if pc == T::ascii(b'*') {
            // "*" == "**" == "***" ...
            while at(p, pi) == T::ascii(b'*') {
                pi += 1;
            }
            // Trailing '*' always succeeds.
            if at(p, pi) == nul {
                return true;
            }
            let rest_p = &p[pi.min(p.len())..];
            while at(s, si) != nul {
                if pathmatch_impl(rest_p, &s[si..], flags) {
                    return true;
                }
                si += 1;
            }
            return false;
        } else if pc == T::ascii(b'[') {
            // Find the end of the [...] character class, ignoring \] that
            // might occur within the class.
            let mut end = pi + 1;
            while at(p, end) != nul && at(p, end) != T::ascii(b']') {
                if at(p, end) == T::ascii(b'\\') && at(p, end + 1) != nul {
                    end += 1;
                }
                end += 1;
            }
            if at(p, end) == T::ascii(b']') {
                // We found [...], try to match it.
                if !pm_list(p, pi + 1, end, at(s, si), flags) {
                    return false;
                }
                pi = end; // Jump to trailing ']' char.
            } else if pc != at(s, si) {
                // No final ']', so just match '['.
                return false;
            }
        } else if pc == T::ascii(b'\\') {
            // Trailing '\\' matches itself.
            if at(p, pi + 1) == nul {
                if at(s, si) != T::ascii(b'\\') {
                    return false;
                }
            } else {
                pi += 1;
                if at(p, pi) != at(s, si) {
                    return false;
                }
            }
        } else if pc == slash {
            if at(s, si) != slash && at(s, si) != nul {
                return false;
            }
            // Note: pattern "/\./" won't match "/"; pm_slashskip()
            // correctly stops at backslash.
            pi = pm_slashskip(p, pi);
            si = pm_slashskip(s, si);
            if at(p, pi) == nul && (flags & PATHMATCH_NO_ANCHOR_END) != 0 {
                return true;
            }
            // Counteract the increment below (C: --p; --s).  The skip may
            // have consumed nothing at the very start, so use wrapping
            // arithmetic on the index like the C pointer does.
            pi = pi.wrapping_sub(1);
            si = si.wrapping_sub(1);
        } else {
            // '$' is special only at end of pattern and only if
            // PATHMATCH_NO_ANCHOR_END is specified.
            if pc == T::ascii(b'$')
                && at(p, pi + 1) == nul
                && (flags & PATHMATCH_NO_ANCHOR_END) != 0
            {
                // "dir" == "dir/" == "dir/."
                return at(s, pm_slashskip(s, si)) == nul;
            }
            // Otherwise, '$' is not special.
            if pc != at(s, si) {
                return false;
            }
        }
        pi = pi.wrapping_add(1);
        si = si.wrapping_add(1);
    }
}

// C: libarchive/archive_pathmatch.c:398 (__archive_pathmatch) and :428 (_w)
fn pathmatch_impl<T: PmChar>(p: &[T], s: &[T], mut flags: i32) -> bool {
    let (slash, nul) = (T::ascii(b'/'), T::ascii(0));
    let mut p = cstr(p);
    let s = cstr(s);

    // Empty pattern only matches the empty string.
    if p.is_empty() {
        return s.is_empty();
    }

    // Leading '^' anchors the start of the pattern.
    if at(p, 0) == T::ascii(b'^') {
        p = &p[1..];
        flags &= !PATHMATCH_NO_ANCHOR_START;
    }

    if at(p, 0) == slash && at(s, 0) != slash {
        return false;
    }

    // Certain patterns anchor implicitly.
    if at(p, 0) == T::ascii(b'*') || at(p, 0) == slash {
        let mut pi = 0;
        let mut si = 0;
        while at(p, pi) == slash {
            pi += 1;
        }
        while at(s, si) == slash {
            si += 1;
        }
        return pm(&p[pi.min(p.len())..], &s[si.min(s.len())..], flags);
    }

    // If start is unanchored, try to match start of each path element.
    if flags & PATHMATCH_NO_ANCHOR_START != 0 {
        let mut si = 0usize;
        // `loop` plays the role of `for (; s != NULL; s = strchr(s, '/'))`.
        loop {
            if at(s, si) == slash {
                si += 1;
            }
            if pm(p, &s[si.min(s.len())..], flags) {
                return true;
            }
            match s[si.min(s.len())..].iter().position(|&c| c == slash) {
                Some(n) => si += n,
                None => return false,
            }
        }
    }

    // Default: Match from beginning.
    let _ = nul;
    pm(p, s, flags)
}

/// Match path `s` against glob pattern `p` (bytes).
// C: libarchive/archive_pathmatch.c:398 (__archive_pathmatch)
pub fn archive_pathmatch(p: &[u8], s: &[u8], flags: i32) -> bool {
    pathmatch_impl(p, s, flags)
}

/// Wide-character variant (`wchar_t` is a signed 32-bit integer on Linux).
// C: libarchive/archive_pathmatch.c:428 (__archive_pathmatch_w)
pub fn archive_pathmatch_w(p: &[i32], s: &[i32], flags: i32) -> bool {
    pathmatch_impl(p, s, flags)
}

/// Variant that models the C `NULL` pointer arguments: a missing pattern
/// behaves like an empty one, and a missing string only matches an empty
/// pattern.
// C: libarchive/archive_pathmatch.c:398 (the `p == NULL` / `s == NULL` tests)
pub fn archive_pathmatch_opt(p: Option<&[u8]>, s: Option<&[u8]>, flags: i32) -> bool {
    match (p, s) {
        (None, s) => s.is_none_or(|s| cstr(s).is_empty()),
        (Some(p), s) if cstr(p).is_empty() => s.is_none_or(|s| cstr(s).is_empty()),
        (Some(_), None) => false,
        (Some(p), Some(s)) => pathmatch_impl(p, s, flags),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, s: &str, f: i32) -> bool {
        archive_pathmatch(p.as_bytes(), s.as_bytes(), f)
    }

    #[test]
    fn basics() {
        assert!(m("a*", "abc", 0));
        assert!(m("a?c", "abc", 0));
        assert!(!m("a?c", "ac", 0));
        assert!(m("[a-c]x", "bx", 0));
        assert!(!m("[!a-c]x", "bx", 0));
        assert!(m("[]", "", 0) == false);
        assert!(m("dir", "dir/", 0));
        assert!(m("dir", "dir/sub", PATHMATCH_NO_ANCHOR_END));
        assert!(m("sub", "dir/sub", PATHMATCH_NO_ANCHOR_START));
        assert!(!m("sub", "dir/sub", 0));
        assert!(m("^dir", "dir", PATHMATCH_NO_ANCHOR_START));
        assert!(m("a$", "a/", PATHMATCH_NO_ANCHOR_END));
        assert!(archive_pathmatch_opt(None, None, 0));
        assert!(!archive_pathmatch_opt(Some(b"x"), None, 0));
    }
}
