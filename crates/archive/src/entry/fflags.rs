//! File flag text <-> bitmap conversion (Linux flag set) from `libarchive/archive_entry.c`
//! (`ae_fflagstostr`, `ae_strtofflags`, `ae_wcstofflags`).
//!
//! C: libarchive/archive_entry.c (the `fileflags[]` table is the `FS_*_FL` subset used on Linux).

// Linux `FS_*_FL` values (linux/fs.h).
pub const FS_SECRM_FL: u64 = 0x0000_0001;
pub const FS_UNRM_FL: u64 = 0x0000_0002;
pub const FS_COMPR_FL: u64 = 0x0000_0004;
pub const FS_SYNC_FL: u64 = 0x0000_0008;
pub const FS_IMMUTABLE_FL: u64 = 0x0000_0010;
pub const FS_APPEND_FL: u64 = 0x0000_0020;
pub const FS_NODUMP_FL: u64 = 0x0000_0040;
pub const FS_NOATIME_FL: u64 = 0x0000_0080;
pub const FS_JOURNAL_DATA_FL: u64 = 0x0000_4000;
pub const FS_NOTAIL_FL: u64 = 0x0000_8000;
pub const FS_DIRSYNC_FL: u64 = 0x0001_0000;
pub const FS_TOPDIR_FL: u64 = 0x0002_0000;
pub const FS_NOCOW_FL: u64 = 0x0080_0000;
pub const FS_PROJINHERIT_FL: u64 = 0x2000_0000;

struct Flag {
    name: &'static str,
    set: u64,
    clear: u64,
}

const fn f(name: &'static str, set: u64, clear: u64) -> Flag {
    Flag { name, set, clear }
}

/// Preferred (shorter) names per flag first, all prefixed by "no".
static FILEFLAGS: [Flag; 19] = [
    f("nosappnd", FS_APPEND_FL, 0),
    f("nosappend", FS_APPEND_FL, 0),
    f("noschg", FS_IMMUTABLE_FL, 0),
    f("noschange", FS_IMMUTABLE_FL, 0),
    f("nosimmutable", FS_IMMUTABLE_FL, 0),
    f("nodump", 0, FS_NODUMP_FL),
    f("noundel", FS_UNRM_FL, 0),
    f("nocompress", FS_COMPR_FL, 0),
    f("noatime", 0, FS_NOATIME_FL),
    f("nodirsync", FS_DIRSYNC_FL, 0),
    f("nojournal-data", FS_JOURNAL_DATA_FL, 0),
    f("nojournal", FS_JOURNAL_DATA_FL, 0),
    f("nosecdel", FS_SECRM_FL, 0),
    f("nosecuredeletion", FS_SECRM_FL, 0),
    f("nosync", FS_SYNC_FL, 0),
    f("notail", 0, FS_NOTAIL_FL),
    f("notopdir", FS_TOPDIR_FL, 0),
    f("nocow", 0, FS_NOCOW_FL),
    f("noprojinherit", FS_PROJINHERIT_FL, 0),
];

fn table() -> impl Iterator<Item = &'static Flag> {
    FILEFLAGS.iter()
}

/// C: `ae_fflagstostr`: comma-separated flag string; `None` if no known flag is set.
pub fn fflagstostr(bitset_in: u64, bitclear_in: u64) -> Option<Vec<u8>> {
    let mut bitset = bitset_in;
    let mut bitclear = bitclear_in;
    let mut bits = bitset | bitclear;
    let mut length = 0usize;
    for flag in table() {
        if bits & (flag.set | flag.clear) != 0 {
            length += flag.name.len() + 1;
            bits &= !(flag.set | flag.clear);
        }
    }
    if length == 0 {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(length);
    for flag in table() {
        let sp = if bitset & flag.set != 0 || bitclear & flag.clear != 0 {
            &flag.name[2..]
        } else if bitset & flag.clear != 0 || bitclear & flag.set != 0 {
            flag.name
        } else {
            continue;
        };
        bitset &= !(flag.set | flag.clear);
        bitclear &= !(flag.set | flag.clear);
        if !out.is_empty() {
            out.push(b',');
        }
        out.extend_from_slice(sp.as_bytes());
    }
    Some(out)
}

/// Generic token scanner shared by the narrow and wide variants.
fn strtofflags_generic<C: Copy + Into<u32>>(
    s: &[C],
    mut l: usize,
    wide_nul_terminated: bool,
) -> (u64, u64, Option<usize>) {
    let at = |i: usize| -> u32 { s.get(i).map_or(0, |&c| c.into()) };
    let is_sep = |c: u32| c == b'\t' as u32 || c == b' ' as u32 || c == b',' as u32;
    let mut set = 0u64;
    let mut clear = 0u64;
    let mut failed: Option<usize> = None;
    let mut start = 0usize;
    // The wide variant is NUL terminated rather than length bounded.
    let nul = |i: usize| wide_nul_terminated && at(i) == 0;
    let cont = |l: usize, i: usize| -> bool {
        if wide_nul_terminated {
            !nul(i)
        } else {
            l > 0
        }
    };
    // Find start of first token.
    while cont(l, start) && is_sep(at(start)) {
        start += 1;
        l = l.wrapping_sub(1);
    }
    while cont(l, start) {
        // Locate end of token.
        let mut end = start;
        while cont(l, end) && !is_sep(at(end)) {
            end += 1;
            l = l.wrapping_sub(1);
        }
        let length = end - start;
        let mut matched = false;
        for flag in table() {
            let name = flag.name.as_bytes();
            let flag_length = name.len();
            let eq = |nm: &[u8]| -> bool {
                nm.iter()
                    .enumerate()
                    .all(|(i, &b)| at(start + i) == b as u32)
            };
            if length == flag_length && eq(name) {
                // Matched "noXXXX", so reverse the sense.
                clear |= flag.set;
                set |= flag.clear;
                matched = true;
                break;
            } else if length + 2 == flag_length && eq(&name[2..]) {
                // Matched "XXXX", so don't reverse.
                set |= flag.set;
                clear |= flag.clear;
                matched = true;
                break;
            }
        }
        // Ignore unknown flag names.
        if !matched && failed.is_none() {
            failed = Some(start);
        }
        // Find start of next token.
        start = end;
        while cont(l, start) && is_sep(at(start)) {
            start += 1;
            l = l.wrapping_sub(1);
        }
    }
    (set, clear, failed)
}

/// C: `ae_strtofflags`.  Returns `(set, clear, offset of the first unrecognized token)`.
pub fn strtofflags(s: &[u8], length: usize) -> (u64, u64, Option<usize>) {
    let l = length.min(s.len());
    strtofflags_generic(&s[..l], l, false)
}

/// C: `ae_wcstofflags` (NUL terminated).
pub fn wcstofflags(s: &[u32]) -> (u64, u64, Option<usize>) {
    strtofflags_generic(s, 0, true)
}
