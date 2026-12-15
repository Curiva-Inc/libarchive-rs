//! `archive_match`: inclusion/exclusion patterns, time and owner matching.
//!
//! C: libarchive/archive_match.c
//!
//! API shape: one method per `archive_match_*` function (prefix dropped).  Functions that return
//! `ARCHIVE_OK`/`ARCHIVE_FAILED`/`ARCHIVE_FATAL` return [`Status`]; the `*_excluded` tests return
//! the C `int` (1 excluded, 0 not excluded, negative status code on error).  Strings are byte
//! strings in the process locale (MBS) or wide strings (`&[u32]`) for the `_w` variants.
//!
//! DEVIATIONS:
//! * `archive_match_*_from_file` opens the file name through `&str` (non-UTF-8 names are
//!   converted lossily).
//! * `ARCHIVE_STATE_NEW` is the only state an `ArchiveMatch` ever has (as in C).

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;

use crate::entry::{Entry, OptBytes};
use crate::error::*;
use crate::getdate::archive_parse_date;
use crate::pathmatch::{archive_pathmatch_opt, archive_pathmatch_w};
use crate::read::ArchiveRead;
use crate::string::{ArchiveMString, ArchiveString};
use crate::util::*;
use crate::virtual_::ArchiveObject;

/// The (multibyte, wide) form of the next unmatched inclusion pattern.
type Unmatched = Option<(Vec<u8>, Vec<u32>)>;

const EINVAL: i32 = libc_consts::EINVAL;

mod libc_consts {
    pub const EINVAL: i32 = 22;
}

pub const ARCHIVE_MATCH_MTIME: i32 = 0x0100;
pub const ARCHIVE_MATCH_CTIME: i32 = 0x0200;
pub const ARCHIVE_MATCH_NEWER: i32 = 0x0001;
pub const ARCHIVE_MATCH_OLDER: i32 = 0x0002;
pub const ARCHIVE_MATCH_EQUAL: i32 = 0x0010;

/// `PATHMATCH_NO_ANCHOR_START` / `PATHMATCH_NO_ANCHOR_END` (archive_pathmatch.h).
const PATHMATCH_NO_ANCHOR_START: i32 = 1;
const PATHMATCH_NO_ANCHOR_END: i32 = 2;

const PATTERN_IS_SET: i32 = 1;
const TIME_IS_SET: i32 = 2;
const ID_IS_SET: i32 = 4;

/// `struct match`.
struct Match {
    matched: bool,
    pattern: ArchiveMString,
}

/// `struct match_list`.
#[derive(Default)]
struct MatchList {
    items: Vec<Match>,
    unmatched_count: usize,
    /// Index of `unmatched_next`, `None` is C's NULL.
    unmatched_next: Option<usize>,
    unmatched_eof: bool,
}

/// `struct match_file`.
struct MatchFile {
    flag: i32,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

/// `struct archive_match`.
pub struct ArchiveMatch {
    pub archive: Archive,
    setflag: i32,
    recursive_include: bool,
    exclusions: MatchList,
    inclusions: MatchList,
    now: i64,
    newer_mtime_filter: i32,
    newer_mtime_sec: i64,
    newer_mtime_nsec: i64,
    newer_ctime_filter: i32,
    newer_ctime_sec: i64,
    newer_ctime_nsec: i64,
    older_mtime_filter: i32,
    older_mtime_sec: i64,
    older_mtime_nsec: i64,
    older_ctime_filter: i32,
    older_ctime_sec: i64,
    older_ctime_nsec: i64,
    /// `exclusion_tree` (keyed by pathname, `strcmp` order) and `exclusion_entry_list`.
    exclusion_tree: BTreeMap<Vec<u8>, MatchFile>,
    inclusion_uids: Vec<i64>,
    inclusion_gids: Vec<i64>,
    inclusion_unames: MatchList,
    inclusion_gnames: MatchList,
}

fn cstr(s: &[u8]) -> &[u8] {
    match s.iter().position(|&c| c == 0) {
        Some(n) => &s[..n],
        None => s,
    }
}

fn wcstr(s: &[u32]) -> &[u32] {
    match s.iter().position(|&c| c == 0) {
        Some(n) => &s[..n],
        None => s,
    }
}

fn to_i32(w: &[u32]) -> Vec<i32> {
    w.iter().map(|&c| c as i32).collect()
}

impl Default for ArchiveMatch {
    fn default() -> Self {
        ArchiveMatch::new()
    }
}

impl ArchiveMatch {
    /// `archive_match_new`.
    // C: libarchive/archive_match.c:211
    pub fn new() -> ArchiveMatch {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        ArchiveMatch {
            archive: Archive::new(ARCHIVE_MATCH_MAGIC),
            setflag: 0,
            recursive_include: true,
            exclusions: MatchList::default(),
            inclusions: MatchList::default(),
            now,
            newer_mtime_filter: 0,
            newer_mtime_sec: 0,
            newer_mtime_nsec: 0,
            newer_ctime_filter: 0,
            newer_ctime_sec: 0,
            newer_ctime_nsec: 0,
            older_mtime_filter: 0,
            older_mtime_sec: 0,
            older_mtime_nsec: 0,
            older_ctime_filter: 0,
            older_ctime_sec: 0,
            older_ctime_nsec: 0,
            exclusion_tree: BTreeMap::new(),
            inclusion_uids: Vec::new(),
            inclusion_gids: Vec::new(),
            inclusion_unames: MatchList::default(),
            inclusion_gnames: MatchList::default(),
        }
    }

    /// `archive_match_free`.
    // C: libarchive/archive_match.c:237
    pub fn free(mut self) -> Status {
        check_magic!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_ANY | ARCHIVE_STATE_FATAL,
            "archive_match_free"
        );
        Status::Ok
    }

    /// `archive_match_excluded`: all exclusion tests.
    // C: libarchive/archive_match.c:261
    pub fn excluded(&mut self, entry: Option<&Entry>) -> i32 {
        check_magic_or!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_excluded_ae",
            ARCHIVE_FATAL
        );
        let Some(entry) = entry else {
            self.archive.set_error(EINVAL, "entry is NULL");
            return ARCHIVE_FAILED;
        };
        let mut r = 0;
        if self.setflag & PATTERN_IS_SET != 0 {
            r = self.path_excluded_mbs(entry.pathname());
            if r != 0 {
                return r;
            }
        }
        if self.setflag & TIME_IS_SET != 0 {
            r = self.time_excluded_impl(entry);
            if r != 0 {
                return r;
            }
        }
        if self.setflag & ID_IS_SET != 0 {
            r = self.owner_excluded_impl(entry);
        }
        r
    }

    // ---- patterns ---------------------------------------------------------------------------

    fn pattern_cmd(
        &mut self,
        name: &str,
        mbs: Option<&[u8]>,
        wcs: Option<&[u32]>,
        incl: bool,
    ) -> Status {
        check_magic!(self, ARCHIVE_MATCH_MAGIC, ARCHIVE_STATE_NEW, name);
        let empty = match (mbs, wcs) {
            (Some(p), _) => cstr(p).is_empty(),
            (None, Some(w)) => wcstr(w).is_empty(),
            (None, None) => true,
        };
        if empty {
            self.archive.set_error(EINVAL, "pattern is empty");
            return Status::Failed;
        }
        if let Some(p) = mbs {
            self.add_pattern_mbs(incl, cstr(p))
        } else {
            self.add_pattern_wcs(incl, wcstr(wcs.unwrap()))
        }
    }

    /// `archive_match_exclude_pattern`.
    // C: libarchive/archive_match.c:322
    pub fn exclude_pattern(&mut self, pattern: impl OptBytes) -> Status {
        self.pattern_cmd(
            "archive_match_exclude_pattern",
            pattern.opt_bytes(),
            None,
            false,
        )
    }

    /// `archive_match_exclude_pattern_w`.
    // C: libarchive/archive_match.c:340
    pub fn exclude_pattern_w(&mut self, pattern: Option<&[u32]>) -> Status {
        self.pattern_cmd("archive_match_exclude_pattern_w", None, pattern, false)
    }

    /// `archive_match_exclude_pattern_from_file`.
    // C: libarchive/archive_match.c:358
    pub fn exclude_pattern_from_file(&mut self, pathname: &[u8], null_separator: bool) -> Status {
        check_magic!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_exclude_pattern_from_file"
        );
        self.add_pattern_from_file(false, pathname, null_separator)
    }

    /// `archive_match_exclude_pattern_from_file_w`.
    // C: libarchive/archive_match.c:371
    pub fn exclude_pattern_from_file_w(
        &mut self,
        pathname: &[u32],
        null_separator: bool,
    ) -> Status {
        check_magic!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_exclude_pattern_from_file_w"
        );
        self.add_pattern_from_file_w(false, pathname, null_separator)
    }

    /// `archive_match_include_pattern`.
    // C: libarchive/archive_match.c:384
    pub fn include_pattern(&mut self, pattern: impl OptBytes) -> Status {
        self.pattern_cmd(
            "archive_match_include_pattern",
            pattern.opt_bytes(),
            None,
            true,
        )
    }

    /// `archive_match_include_pattern_w`.
    // C: libarchive/archive_match.c:402
    pub fn include_pattern_w(&mut self, pattern: Option<&[u32]>) -> Status {
        self.pattern_cmd("archive_match_include_pattern_w", None, pattern, true)
    }

    /// `archive_match_include_pattern_from_file`.
    // C: libarchive/archive_match.c:420
    pub fn include_pattern_from_file(&mut self, pathname: &[u8], null_separator: bool) -> Status {
        check_magic!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_include_pattern_from_file"
        );
        self.add_pattern_from_file(true, pathname, null_separator)
    }

    /// `archive_match_include_pattern_from_file_w`.
    // C: libarchive/archive_match.c:433
    pub fn include_pattern_from_file_w(
        &mut self,
        pathname: &[u32],
        null_separator: bool,
    ) -> Status {
        check_magic!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_include_pattern_from_file_w"
        );
        self.add_pattern_from_file_w(true, pathname, null_separator)
    }

    /// `archive_match_path_excluded`.
    // C: libarchive/archive_match.c:452
    pub fn path_excluded(&mut self, entry: Option<&Entry>) -> i32 {
        check_magic_or!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_path_excluded",
            ARCHIVE_FATAL
        );
        let Some(entry) = entry else {
            self.archive.set_error(EINVAL, "entry is NULL");
            return ARCHIVE_FAILED;
        };
        // If we don't have exclusion/inclusion pattern set at all, the entry is always not
        // excluded.
        if self.setflag & PATTERN_IS_SET == 0 {
            return 0;
        }
        self.path_excluded_mbs(entry.pathname())
    }

    /// `archive_match_set_inclusion_recursion`.
    // C: libarchive/archive_match.c:488
    pub fn set_inclusion_recursion(&mut self, enabled: bool) -> Status {
        check_magic!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_set_inclusion_recursion"
        );
        self.recursive_include = enabled;
        Status::Ok
    }

    /// `archive_match_path_unmatched_inclusions`.
    // C: libarchive/archive_match.c:503
    pub fn path_unmatched_inclusions(&mut self) -> i32 {
        check_magic_or!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_unmatched_inclusions",
            ARCHIVE_FATAL
        );
        if self.inclusions.unmatched_count > i32::MAX as usize {
            return i32::MAX;
        }
        self.inclusions.unmatched_count as i32
    }

    /// `archive_match_path_unmatched_inclusions_next`: `(status, pattern)`.
    // C: libarchive/archive_match.c:518
    pub fn path_unmatched_inclusions_next(&mut self) -> (Status, Option<Vec<u8>>) {
        check_magic_or!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_unmatched_inclusions_next",
            (Status::Fatal, None)
        );
        let (r, v) = self.match_list_unmatched_inclusions_next(true);
        (r, v.map(|v| v.0))
    }

    /// `archive_match_path_unmatched_inclusions_next_w`.
    // C: libarchive/archive_match.c:535
    pub fn path_unmatched_inclusions_next_w(&mut self) -> (Status, Option<Vec<u32>>) {
        check_magic_or!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_unmatched_inclusions_next_w",
            (Status::Fatal, None)
        );
        let (r, v) = self.match_list_unmatched_inclusions_next(false);
        (r, v.map(|v| v.1))
    }

    // C: libarchive/archive_match.c:553 (add_pattern_mbs)
    fn add_pattern_mbs(&mut self, incl: bool, pattern: &[u8]) -> Status {
        // Both "foo/" and "foo" should match "foo/bar".
        let mut len = pattern.len();
        if len > 0 && pattern[len - 1] == b'/' {
            len -= 1;
        }
        let mut m = Match {
            matched: false,
            pattern: ArchiveMString::new(),
        };
        m.pattern.copy_mbs_len(Some(pattern), len);
        let list = if incl {
            &mut self.inclusions
        } else {
            &mut self.exclusions
        };
        list.items.push(m);
        list.unmatched_count += 1;
        self.setflag |= PATTERN_IS_SET;
        Status::Ok
    }

    // C: libarchive/archive_match.c:577 (add_pattern_wcs)
    fn add_pattern_wcs(&mut self, incl: bool, pattern: &[u32]) -> Status {
        let mut len = pattern.len();
        if len > 0 && pattern[len - 1] == b'/' as u32 {
            len -= 1;
        }
        let mut m = Match {
            matched: false,
            pattern: ArchiveMString::new(),
        };
        m.pattern.copy_wcs_len(Some(pattern), len);
        let list = if incl {
            &mut self.inclusions
        } else {
            &mut self.exclusions
        };
        list.items.push(m);
        list.unmatched_count += 1;
        self.setflag |= PATTERN_IS_SET;
        Status::Ok
    }

    fn add_pattern_from_file_w(
        &mut self,
        incl: bool,
        pathname: &[u32],
        null_separator: bool,
    ) -> Status {
        // archive_read_open_filename_w: the wide name is converted to the locale charset.
        let mut as_ = ArchiveString::new();
        if as_.append_from_wcs(wcstr(pathname)) < 0 {
            // Mirrors the open failure of the C (conversion failure).
            self.archive.set_error(
                -1,
                "Can't convert a wide-character file name to a multi-byte string",
            );
            return Status::Failed;
        }
        let p = as_.as_bytes().to_vec();
        self.add_pattern_from_file(incl, &p, null_separator)
    }

    // C: libarchive/archive_match.c:600 (add_pattern_from_file)
    fn add_pattern_from_file(
        &mut self,
        incl: bool,
        pathname: &[u8],
        null_separator: bool,
    ) -> Status {
        let mut ar = ArchiveRead::new();
        let mut r = crate::read::format::raw::support(&mut ar);
        if r == Status::Ok {
            r = crate::read::format::empty::support(&mut ar);
        }
        if r != Status::Ok {
            self.archive.copy_error_from(&ar.archive);
            ar.free();
            return r;
        }
        let path = String::from_utf8_lossy(cstr(pathname)).into_owned();
        r = ar.open_filename(Some(&path), 512 * 20);
        if r != Status::Ok {
            self.archive.copy_error_from(&ar.archive);
            ar.free();
            return r;
        }
        let (r1, _) = ar.next_header();
        if r1 != Status::Ok {
            if r1 == Status::Eof {
                ar.free();
                return Status::Ok;
            }
            self.archive.copy_error_from(&ar.archive);
            ar.free();
            return r1;
        }
        let mut as_: Vec<u8> = Vec::new();
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let r;
        loop {
            let (rr, buff, _off) = ar.read_data_block();
            if rr != Status::Ok {
                r = rr;
                break;
            }
            let mut b = 0usize;
            let mut size = buff.len();
            while size > 0 {
                let s = b;
                let mut length = 0usize;
                let mut found_separator = false;
                while length < size {
                    let c = buff[b];
                    if null_separator {
                        if c == 0 {
                            found_separator = true;
                            break;
                        }
                    } else if c == 0x0d || c == 0x0a {
                        found_separator = true;
                        break;
                    }
                    b += 1;
                    length += 1;
                }
                if !found_separator {
                    as_.extend_from_slice(&buff[s..s + length]);
                    // Read next data block.
                    break;
                }
                b += 1;
                size -= length + 1;
                as_.extend_from_slice(&buff[s..s + length]);
                // If the line is not empty, add the pattern.
                if !as_.is_empty() {
                    patterns.push(std::mem::take(&mut as_));
                }
            }
        }
        // Patterns are added as the C does it, in order, as they are found; adding them after the
        // read loop cannot fail (add_pattern_mbs only fails on ENOMEM).
        for p in patterns {
            let rr = self.add_pattern_mbs(incl, cstr(&p));
            if rr != Status::Ok {
                ar.free();
                return rr;
            }
        }
        // If an error occurred, report it immediately.
        if r < Status::Ok {
            self.archive.copy_error_from(&ar.archive);
            ar.free();
            return r;
        }
        // If the line is not empty, add the pattern.
        if r == Status::Eof && !as_.is_empty() {
            let rr = self.add_pattern_mbs(incl, cstr(&as_));
            if rr != Status::Ok {
                ar.free();
                return rr;
            }
        }
        ar.free();
        Status::Ok
    }

    // C: libarchive/archive_match.c:730 (path_excluded); `pathname` is the mbs name.
    fn path_excluded_mbs(&mut self, pathname: Option<&[u8]>) -> i32 {
        self.path_excluded_impl(true, pathname, None)
    }

    fn path_excluded_impl(&mut self, mbs: bool, pn: Option<&[u8]>, pnw: Option<&[u32]>) -> i32 {
        let recursive = self.recursive_include;
        let pnw_i: Option<Vec<i32>> = pnw.map(to_i32);
        let test = |m: &Match, flag: i32| -> i32 {
            if mbs {
                let (r, p) = m.pattern.get_mbs();
                if r == 0 {
                    return archive_pathmatch_opt(p, pn, flag) as i32;
                }
            } else {
                let (r, p) = m.pattern.get_wcs();
                if r == 0 {
                    let p: Vec<i32> = p.map(to_i32).unwrap_or_default();
                    let s: Vec<i32> = pnw_i.clone().unwrap_or_default();
                    return archive_pathmatch_w(&p, &s, flag) as i32;
                }
            }
            0
        };
        let incl_flag = if recursive {
            PATHMATCH_NO_ANCHOR_END
        } else {
            0
        };
        let excl_flag = PATHMATCH_NO_ANCHOR_START | PATHMATCH_NO_ANCHOR_END;

        // Mark off any unmatched inclusions.  In particular, if a filename does appear in the
        // archive and is explicitly included and excluded, then we don't report it as missing
        // even though we don't extract it.
        let mut matched = false;
        for i in 0..self.inclusions.items.len() {
            if !self.inclusions.items[i].matched {
                let r = test(&self.inclusions.items[i], incl_flag);
                if r != 0 {
                    self.inclusions.unmatched_count -= 1;
                    self.inclusions.items[i].matched = true;
                    matched = true;
                }
            }
        }
        // Exclusions take priority.
        for m in &self.exclusions.items {
            let r = test(m, excl_flag);
            if r != 0 {
                return r;
            }
        }
        // It's not excluded and we found an inclusion above, so it's included.
        if matched {
            return 0;
        }
        // We didn't find an unmatched inclusion, check the remaining ones.
        for m in &self.inclusions.items {
            // We looked at previously-unmatched inclusions already.
            if m.matched && test(m, incl_flag) != 0 {
                return 0;
            }
        }
        // If there were inclusions, default is to exclude.
        if !self.inclusions.items.is_empty() {
            return 1;
        }
        // No explicit inclusions, default is to match.
        0
    }

    // C: libarchive/archive_match.c:930 (match_list_unmatched_inclusions_next)
    fn match_list_unmatched_inclusions_next(&mut self, mbs: bool) -> (Status, Unmatched) {
        let list = &mut self.inclusions;
        if list.unmatched_eof {
            list.unmatched_eof = false;
            return (Status::Eof, None);
        }
        if list.unmatched_next.is_none() {
            if list.unmatched_count == 0 {
                return (Status::Eof, None);
            }
            list.unmatched_next = Some(0);
        }
        let mut i = list.unmatched_next.unwrap();
        while i < list.items.len() {
            let m = &list.items[i];
            if m.matched {
                i += 1;
                continue;
            }
            let v = if mbs {
                let (_, p) = m.pattern.get_mbs();
                (p.unwrap_or(b"").to_vec(), Vec::new())
            } else {
                let (_, p) = m.pattern.get_wcs();
                (Vec::new(), p.unwrap_or(&[]).to_vec())
            };
            list.unmatched_next = if i + 1 < list.items.len() {
                Some(i + 1)
            } else {
                None
            };
            if list.unmatched_next.is_none() {
                // To return EOF next time.
                list.unmatched_eof = true;
            }
            return (Status::Ok, Some(v));
        }
        list.unmatched_next = None;
        (Status::Eof, None)
    }

    // ---- time -------------------------------------------------------------------------------

    /// `archive_match_include_time`.
    // C: libarchive/archive_match.c:991
    pub fn include_time(&mut self, flag: i32, sec: i64, nsec: i64) -> Status {
        let r = self.validate_time_flag(flag, "archive_match_include_time");
        if r != Status::Ok {
            return r;
        }
        self.set_timefilter(flag, sec, nsec, sec, nsec)
    }

    /// `archive_match_include_date`.
    // C: libarchive/archive_match.c:1003
    pub fn include_date(&mut self, flag: i32, datestr: impl OptBytes) -> Status {
        let r = self.validate_time_flag(flag, "archive_match_include_date");
        if r != Status::Ok {
            return r;
        }
        self.set_timefilter_date(flag, datestr.opt_bytes())
    }

    /// `archive_match_include_date_w`.
    // C: libarchive/archive_match.c:1015
    pub fn include_date_w(&mut self, flag: i32, datestr: Option<&[u32]>) -> Status {
        let r = self.validate_time_flag(flag, "archive_match_include_date_w");
        if r != Status::Ok {
            return r;
        }
        self.set_timefilter_date_w(flag, datestr)
    }

    /// `archive_match_include_file_time`.
    // C: libarchive/archive_match.c:1027
    pub fn include_file_time(&mut self, flag: i32, pathname: impl OptBytes) -> Status {
        let r = self.validate_time_flag(flag, "archive_match_include_file_time");
        if r != Status::Ok {
            return r;
        }
        self.set_timefilter_pathname_mbs(flag, pathname.opt_bytes())
    }

    /// `archive_match_include_file_time_w`.
    // C: libarchive/archive_match.c:1040
    pub fn include_file_time_w(&mut self, flag: i32, pathname: Option<&[u32]>) -> Status {
        let r = self.validate_time_flag(flag, "archive_match_include_file_time_w");
        if r != Status::Ok {
            return r;
        }
        self.set_timefilter_pathname_wcs(flag, pathname)
    }

    /// `archive_match_exclude_entry`.
    // C: libarchive/archive_match.c:1053
    pub fn exclude_entry(&mut self, flag: i32, entry: Option<&Entry>) -> Status {
        check_magic!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_time_include_entry"
        );
        let Some(entry) = entry else {
            self.archive.set_error(EINVAL, "entry is NULL");
            return Status::Failed;
        };
        let r = self.validate_time_flag(flag, "archive_match_exclude_entry");
        if r != Status::Ok {
            return r;
        }
        self.add_entry(flag, entry)
    }

    /// `archive_match_time_excluded`.
    // C: libarchive/archive_match.c:1081
    pub fn time_excluded(&mut self, entry: Option<&Entry>) -> i32 {
        check_magic_or!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_time_excluded_ae",
            ARCHIVE_FATAL
        );
        let Some(entry) = entry else {
            self.archive.set_error(EINVAL, "entry is NULL");
            return ARCHIVE_FAILED;
        };
        // If we don't have inclusion time set at all, the entry is always not excluded.
        if self.setflag & TIME_IS_SET == 0 {
            return 0;
        }
        self.time_excluded_impl(entry)
    }

    // C: libarchive/archive_match.c:1102
    fn validate_time_flag(&mut self, flag: i32, func: &str) -> Status {
        check_magic!(self, ARCHIVE_MATCH_MAGIC, ARCHIVE_STATE_NEW, func);
        // Check a type of time.
        if flag & ((!(ARCHIVE_MATCH_MTIME | ARCHIVE_MATCH_CTIME)) & 0xff00) != 0 {
            self.archive.set_error(EINVAL, "Invalid time flag");
            return Status::Failed;
        }
        if flag & (ARCHIVE_MATCH_MTIME | ARCHIVE_MATCH_CTIME) == 0 {
            self.archive.set_error(EINVAL, "No time flag");
            return Status::Failed;
        }
        // Check a type of comparison.
        if flag & ((!(ARCHIVE_MATCH_NEWER | ARCHIVE_MATCH_OLDER | ARCHIVE_MATCH_EQUAL)) & 0x00ff)
            != 0
        {
            self.archive.set_error(EINVAL, "Invalid comparison flag");
            return Status::Failed;
        }
        if flag & (ARCHIVE_MATCH_NEWER | ARCHIVE_MATCH_OLDER | ARCHIVE_MATCH_EQUAL) == 0 {
            self.archive.set_error(EINVAL, "No comparison flag");
            return Status::Failed;
        }
        Status::Ok
    }

    // C: libarchive/archive_match.c:1141 (set_timefilter)
    fn set_timefilter(
        &mut self,
        timetype: i32,
        msec: i64,
        mnsec: i64,
        csec: i64,
        cnsec: i64,
    ) -> Status {
        let just_equal = |t: i32| {
            (t & (ARCHIVE_MATCH_EQUAL | ARCHIVE_MATCH_NEWER | ARCHIVE_MATCH_OLDER))
                == ARCHIVE_MATCH_EQUAL
        };
        if timetype & ARCHIVE_MATCH_MTIME != 0 {
            if timetype & ARCHIVE_MATCH_NEWER != 0 || just_equal(timetype) {
                self.newer_mtime_filter = timetype;
                self.newer_mtime_sec = msec;
                self.newer_mtime_nsec = mnsec;
                self.setflag |= TIME_IS_SET;
            }
            if timetype & ARCHIVE_MATCH_OLDER != 0 || just_equal(timetype) {
                self.older_mtime_filter = timetype;
                self.older_mtime_sec = msec;
                self.older_mtime_nsec = mnsec;
                self.setflag |= TIME_IS_SET;
            }
        }
        if timetype & ARCHIVE_MATCH_CTIME != 0 {
            if timetype & ARCHIVE_MATCH_NEWER != 0 || just_equal(timetype) {
                self.newer_ctime_filter = timetype;
                self.newer_ctime_sec = csec;
                self.newer_ctime_nsec = cnsec;
                self.setflag |= TIME_IS_SET;
            }
            if timetype & ARCHIVE_MATCH_OLDER != 0 || just_equal(timetype) {
                self.older_ctime_filter = timetype;
                self.older_ctime_sec = csec;
                self.older_ctime_nsec = cnsec;
                self.setflag |= TIME_IS_SET;
            }
        }
        Status::Ok
    }

    // C: libarchive/archive_match.c:1176 (set_timefilter_date)
    fn set_timefilter_date(&mut self, timetype: i32, datestr: Option<&[u8]>) -> Status {
        let d = match datestr {
            Some(d) if !cstr(d).is_empty() => cstr(d),
            _ => {
                self.archive.set_error(EINVAL, "date is empty");
                return Status::Failed;
            }
        };
        let t = archive_parse_date(self.now, d);
        if t == -1 {
            self.archive.set_error(EINVAL, "invalid date string");
            return Status::Failed;
        }
        self.set_timefilter(timetype, t, 0, t, 0)
    }

    // C: libarchive/archive_match.c:1194 (set_timefilter_date_w)
    fn set_timefilter_date_w(&mut self, timetype: i32, datestr: Option<&[u32]>) -> Status {
        let d = match datestr {
            Some(d) if !wcstr(d).is_empty() => wcstr(d),
            _ => {
                self.archive.set_error(EINVAL, "date is empty");
                return Status::Failed;
            }
        };
        let mut as_ = ArchiveString::new();
        if as_.append_from_wcs(d) < 0 {
            self.archive.set_error(-1, "Failed to convert WCS to MBS");
            return Status::Failed;
        }
        let t = archive_parse_date(self.now, as_.as_bytes());
        if t == -1 {
            self.archive.set_error(EINVAL, "invalid date string");
            return Status::Failed;
        }
        self.set_timefilter(timetype, t, 0, t, 0)
    }

    // C: libarchive/archive_match.c:1352 (set_timefilter_pathname_mbs, POSIX branch)
    fn set_timefilter_pathname_mbs(&mut self, timetype: i32, path: Option<&[u8]>) -> Status {
        let p = match path {
            Some(p) if !cstr(p).is_empty() => cstr(p),
            _ => {
                self.archive.set_error(EINVAL, "pathname is empty");
                return Status::Failed;
            }
        };
        use std::os::unix::ffi::OsStrExt;
        match std::fs::metadata(std::ffi::OsStr::from_bytes(p)) {
            Err(e) => {
                self.archive
                    .set_error(e.raw_os_error().unwrap_or(0), "Failed to stat()");
                Status::Failed
            }
            Ok(md) => {
                // set_timefilter_stat: copy_stat into an entry, then read the times back.
                let mut ae = Entry::new();
                ae.copy_stat(&crate::entry::Stat {
                    st_dev: md.dev(),
                    st_ino: md.ino(),
                    st_mode: md.mode(),
                    st_nlink: md.nlink() as u32,
                    st_uid: md.uid(),
                    st_gid: md.gid(),
                    st_rdev: md.rdev(),
                    st_size: md.size() as i64,
                    st_atime: md.atime(),
                    st_atime_nsec: md.atime_nsec(),
                    st_mtime: md.mtime(),
                    st_mtime_nsec: md.mtime_nsec(),
                    st_ctime: md.ctime(),
                    st_ctime_nsec: md.ctime_nsec(),
                });
                self.set_timefilter(
                    timetype,
                    ae.mtime(),
                    ae.mtime_nsec(),
                    ae.ctime(),
                    ae.ctime_nsec(),
                )
            }
        }
    }

    // C: libarchive/archive_match.c:1371 (set_timefilter_pathname_wcs, POSIX branch)
    fn set_timefilter_pathname_wcs(&mut self, timetype: i32, path: Option<&[u32]>) -> Status {
        let p = match path {
            Some(p) if !wcstr(p).is_empty() => wcstr(p),
            _ => {
                self.archive.set_error(EINVAL, "pathname is empty");
                return Status::Failed;
            }
        };
        // Convert WCS filename to MBS filename.
        let mut as_ = ArchiveString::new();
        if as_.append_from_wcs(p) < 0 {
            self.archive.set_error(-1, "Failed to convert WCS to MBS");
            return Status::Failed;
        }
        let b = as_.as_bytes().to_vec();
        self.set_timefilter_pathname_mbs(timetype, Some(&b))
    }

    // C: libarchive/archive_match.c:1418 (add_entry)
    fn add_entry(&mut self, flag: i32, entry: &Entry) -> Status {
        let Some(pathname) = entry.pathname() else {
            self.archive.set_error(EINVAL, "pathname is NULL");
            return Status::Failed;
        };
        // archive_mstring_copy_mbs + archive_mstring_get_mbs: the name up to its NUL.
        let key = cstr(pathname).to_vec();
        let f = MatchFile {
            flag,
            mtime_sec: entry.mtime(),
            mtime_nsec: entry.mtime_nsec(),
            ctime_sec: entry.ctime(),
            ctime_nsec: entry.ctime_nsec(),
        };
        if let Some(f2) = self.exclusion_tree.get_mut(&key) {
            // We always overwrite comparison condition.
            *f2 = f;
            return Status::Ok;
        }
        self.exclusion_tree.insert(key, f);
        self.setflag |= TIME_IS_SET;
        Status::Ok
    }

    // C: libarchive/archive_match.c:1470 (time_excluded)
    fn time_excluded_impl(&self, entry: &Entry) -> i32 {
        // If this file/dir is excluded by a time comparison, skip it.
        if self.newer_ctime_filter != 0 {
            // If ctime is not set, use mtime instead.
            let (sec, nsec) = if entry.ctime_is_set() {
                (entry.ctime(), entry.ctime_nsec())
            } else {
                (entry.mtime(), entry.mtime_nsec())
            };
            if sec < self.newer_ctime_sec {
                return 1; // Too old, skip it.
            }
            if sec == self.newer_ctime_sec {
                if nsec < self.newer_ctime_nsec {
                    return 1;
                }
                if nsec == self.newer_ctime_nsec
                    && (self.newer_ctime_filter & ARCHIVE_MATCH_EQUAL) == 0
                {
                    return 1; // Equal, skip it.
                }
            }
        }
        if self.older_ctime_filter != 0 {
            let (sec, nsec) = if entry.ctime_is_set() {
                (entry.ctime(), entry.ctime_nsec())
            } else {
                (entry.mtime(), entry.mtime_nsec())
            };
            if sec > self.older_ctime_sec {
                return 1; // Too new, skip it.
            }
            if sec == self.older_ctime_sec {
                if nsec > self.older_ctime_nsec {
                    return 1;
                }
                if nsec == self.older_ctime_nsec
                    && (self.older_ctime_filter & ARCHIVE_MATCH_EQUAL) == 0
                {
                    return 1;
                }
            }
        }
        if self.newer_mtime_filter != 0 {
            let sec = entry.mtime();
            if sec < self.newer_mtime_sec {
                return 1;
            }
            if sec == self.newer_mtime_sec {
                let nsec = entry.mtime_nsec();
                if nsec < self.newer_mtime_nsec {
                    return 1;
                }
                if nsec == self.newer_mtime_nsec
                    && (self.newer_mtime_filter & ARCHIVE_MATCH_EQUAL) == 0
                {
                    return 1;
                }
            }
        }
        if self.older_mtime_filter != 0 {
            let sec = entry.mtime();
            if sec > self.older_mtime_sec {
                return 1;
            }
            let nsec = entry.mtime_nsec();
            if sec == self.older_mtime_sec {
                if nsec > self.older_mtime_nsec {
                    return 1;
                }
                if nsec == self.older_mtime_nsec
                    && (self.older_mtime_filter & ARCHIVE_MATCH_EQUAL) == 0
                {
                    return 1;
                }
            }
        }
        // If there is no exclusion list, include the file.
        if self.exclusion_tree.is_empty() {
            return 0;
        }
        let Some(pathname) = entry.pathname() else {
            return 0;
        };
        let Some(f) = self.exclusion_tree.get(cstr(pathname)) else {
            // If the file wasn't rejected, include it.
            return 0;
        };
        if f.flag & ARCHIVE_MATCH_CTIME != 0 {
            let sec = entry.ctime();
            if f.ctime_sec > sec {
                if f.flag & ARCHIVE_MATCH_OLDER != 0 {
                    return 1;
                }
            } else if f.ctime_sec < sec {
                if f.flag & ARCHIVE_MATCH_NEWER != 0 {
                    return 1;
                }
            } else {
                let nsec = entry.ctime_nsec();
                if f.ctime_nsec > nsec {
                    if f.flag & ARCHIVE_MATCH_OLDER != 0 {
                        return 1;
                    }
                } else if f.ctime_nsec < nsec {
                    if f.flag & ARCHIVE_MATCH_NEWER != 0 {
                        return 1;
                    }
                } else if f.flag & ARCHIVE_MATCH_EQUAL != 0 {
                    return 1;
                }
            }
        }
        if f.flag & ARCHIVE_MATCH_MTIME != 0 {
            let sec = entry.mtime();
            if f.mtime_sec > sec {
                if f.flag & ARCHIVE_MATCH_OLDER != 0 {
                    return 1;
                }
            } else if f.mtime_sec < sec {
                if f.flag & ARCHIVE_MATCH_NEWER != 0 {
                    return 1;
                }
            } else {
                let nsec = entry.mtime_nsec();
                if f.mtime_nsec > nsec {
                    if f.flag & ARCHIVE_MATCH_OLDER != 0 {
                        return 1;
                    }
                } else if f.mtime_nsec < nsec {
                    if f.flag & ARCHIVE_MATCH_NEWER != 0 {
                        return 1;
                    }
                } else if f.flag & ARCHIVE_MATCH_EQUAL != 0 {
                    return 1;
                }
            }
        }
        0
    }

    // ---- owners -----------------------------------------------------------------------------

    /// `archive_match_include_uid`.
    // C: libarchive/archive_match.c:1655
    pub fn include_uid(&mut self, uid: i64) -> Status {
        check_magic!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_include_uid"
        );
        Self::add_owner_id(&mut self.inclusion_uids, uid);
        self.setflag |= ID_IS_SET;
        Status::Ok
    }

    /// `archive_match_include_gid`.
    // C: libarchive/archive_match.c:1666
    pub fn include_gid(&mut self, gid: i64) -> Status {
        check_magic!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_include_gid"
        );
        Self::add_owner_id(&mut self.inclusion_gids, gid);
        self.setflag |= ID_IS_SET;
        Status::Ok
    }

    /// `archive_match_include_uname`.
    // C: libarchive/archive_match.c:1677
    pub fn include_uname(&mut self, uname: impl OptBytes) -> Status {
        check_magic!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_include_uname"
        );
        self.add_owner_name(false, uname.opt_bytes(), None)
    }

    /// `archive_match_include_uname_w`.
    // C: libarchive/archive_match.c:1688
    pub fn include_uname_w(&mut self, uname: Option<&[u32]>) -> Status {
        check_magic!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_include_uname_w"
        );
        self.add_owner_name(false, None, uname)
    }

    /// `archive_match_include_gname`.
    // C: libarchive/archive_match.c:1699
    pub fn include_gname(&mut self, gname: impl OptBytes) -> Status {
        check_magic!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_include_gname"
        );
        self.add_owner_name(true, gname.opt_bytes(), None)
    }

    /// `archive_match_include_gname_w`.
    // C: libarchive/archive_match.c:1710
    pub fn include_gname_w(&mut self, gname: Option<&[u32]>) -> Status {
        check_magic!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_include_gname_w"
        );
        self.add_owner_name(true, None, gname)
    }

    /// `archive_match_owner_excluded`.
    // C: libarchive/archive_match.c:1727
    pub fn owner_excluded(&mut self, entry: Option<&Entry>) -> i32 {
        check_magic_or!(
            self,
            ARCHIVE_MATCH_MAGIC,
            ARCHIVE_STATE_NEW,
            "archive_match_id_excluded_ae",
            ARCHIVE_FATAL
        );
        let Some(entry) = entry else {
            self.archive.set_error(EINVAL, "entry is NULL");
            return ARCHIVE_FAILED;
        };
        // If we don't have inclusion id set at all, the entry is always not excluded.
        if self.setflag & ID_IS_SET == 0 {
            return 0;
        }
        self.owner_excluded_impl(entry)
    }

    // C: libarchive/archive_match.c:1748 (add_owner_id): sorted set of ids.
    fn add_owner_id(ids: &mut Vec<i64>, id: i64) {
        match ids.binary_search(&id) {
            Ok(_) => {}
            Err(i) => ids.insert(i, id),
        }
    }

    // C: libarchive/archive_match.c:1790 (add_owner_name)
    fn add_owner_name(&mut self, gname: bool, mbs: Option<&[u8]>, wcs: Option<&[u32]>) -> Status {
        let mut m = Match {
            matched: false,
            pattern: ArchiveMString::new(),
        };
        if let Some(b) = mbs {
            m.pattern.copy_mbs(Some(cstr(b)));
        } else if let Some(w) = wcs {
            m.pattern.copy_wcs(Some(wcstr(w)));
        } else {
            m.pattern.copy_mbs(None);
        }
        let list = if gname {
            &mut self.inclusion_gnames
        } else {
            &mut self.inclusion_unames
        };
        list.items.push(m);
        list.unmatched_count += 1;
        self.setflag |= ID_IS_SET;
        Status::Ok
    }

    // C: libarchive/archive_match.c:1812 (match_owner_name_mbs)
    fn match_owner_name(list: &mut MatchList, name: Option<&[u8]>) -> i32 {
        let name = match name {
            Some(n) if !cstr(n).is_empty() => cstr(n),
            _ => return 0,
        };
        for m in list.items.iter_mut() {
            let (_, p) = m.pattern.get_mbs();
            if let Some(p) = p {
                if cstr(p) == name {
                    m.matched = true;
                    return 1;
                }
            }
        }
        0
    }

    // C: libarchive/archive_match.c:1865 (owner_excluded)
    fn owner_excluded_impl(&mut self, entry: &Entry) -> i32 {
        if !self.inclusion_uids.is_empty()
            && self.inclusion_uids.binary_search(&entry.uid()).is_err()
        {
            return 1;
        }
        if !self.inclusion_gids.is_empty()
            && self.inclusion_gids.binary_search(&entry.gid()).is_err()
        {
            return 1;
        }
        if !self.inclusion_unames.items.is_empty() {
            let r = Self::match_owner_name(&mut self.inclusion_unames, entry.uname());
            if r == 0 {
                return 1;
            } else if r < 0 {
                return r;
            }
        }
        if !self.inclusion_gnames.items.is_empty() {
            let r = Self::match_owner_name(&mut self.inclusion_gnames, entry.gname());
            if r == 0 {
                return 1;
            } else if r < 0 {
                return r;
            }
        }
        0
    }
}

impl ArchiveObject for ArchiveMatch {
    fn archive(&self) -> &Archive {
        &self.archive
    }
    fn archive_mut(&mut self) -> &mut Archive {
        &mut self.archive
    }
    fn close(&mut self) -> Status {
        // archive_match has no close entry in the vtable of C; archive_close is a no-op for it.
        Status::Ok
    }
    fn free(self: Box<Self>) -> Status {
        ArchiveMatch::free(*self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(path: &str) -> Entry {
        let mut e = Entry::new();
        e.copy_pathname(path);
        e
    }

    #[test]
    fn exclusion_and_inclusion() {
        let mut m = ArchiveMatch::new();
        assert_eq!(m.exclude_pattern("*.o"), Status::Ok);
        assert_eq!(m.path_excluded(Some(&e("a/b.o"))), 1);
        assert_eq!(m.path_excluded(Some(&e("a/b.c"))), 0);
        assert_eq!(m.include_pattern("a/"), Status::Ok);
        assert_eq!(m.path_excluded(Some(&e("a/b.c"))), 0);
        assert_eq!(m.path_excluded(Some(&e("z/b.c"))), 1);
        assert_eq!(m.path_unmatched_inclusions(), 0);
        assert_eq!(m.exclude_pattern(""), Status::Failed);
        assert_eq!(m.archive.error_string(), Some("pattern is empty"));
        assert_eq!(m.path_excluded(None), ARCHIVE_FAILED);
        assert_eq!(m.archive.error_string(), Some("entry is NULL"));
    }
}
