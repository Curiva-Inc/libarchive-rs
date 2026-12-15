//! mtree specification writer (default, `mtree-classic`, and the keyword options).
//!
//! C: libarchive/archive_write_set_format_mtree.c

use std::collections::BTreeMap;

use rs_digest::{Digest, Md5, Rmd160, Sha1, Sha256, Sha384, Sha512};

use crate::entry::{
    Entry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG, AE_IFSOCK,
    AE_MSET_DIGEST_MD5, AE_MSET_DIGEST_RMD160, AE_MSET_DIGEST_SHA1, AE_MSET_DIGEST_SHA256,
    AE_MSET_DIGEST_SHA384, AE_MSET_DIGEST_SHA512, ARCHIVE_ENTRY_DIGEST_MD5,
    ARCHIVE_ENTRY_DIGEST_RMD160, ARCHIVE_ENTRY_DIGEST_SHA1, ARCHIVE_ENTRY_DIGEST_SHA256,
    ARCHIVE_ENTRY_DIGEST_SHA384, ARCHIVE_ENTRY_DIGEST_SHA512,
};
use crate::error::*;
use crate::util::*;
use crate::write::{ArchiveWrite, FormatInfo, FormatWriter};

const INDENTNAMELEN: isize = 15;
const MAXLINELEN: isize = 80;

// Keyword options.
const F_CKSUM: i32 = 0x0000_0001;
const F_DEV: i32 = 0x0000_0002;
const F_FLAGS: i32 = 0x0000_0008;
const F_GID: i32 = 0x0000_0010;
const F_GNAME: i32 = 0x0000_0020;
const F_MD5: i32 = 0x0000_0100;
const F_MODE: i32 = 0x0000_0200;
const F_NLINK: i32 = 0x0000_0400;
const F_RMD160: i32 = 0x0000_2000;
const F_SHA1: i32 = 0x0000_4000;
const F_SIZE: i32 = 0x0000_8000;
const F_SLINK: i32 = 0x0001_0000;
const F_TIME: i32 = 0x0004_0000;
const F_TYPE: i32 = 0x0008_0000;
const F_UID: i32 = 0x0010_0000;
const F_UNAME: i32 = 0x0020_0000;
const F_SHA256: i32 = 0x0080_0000;
const F_SHA384: i32 = 0x0100_0000;
const F_SHA512: i32 = 0x0200_0000;
const F_INO: i32 = 0x0400_0000;
const F_RESDEV: i32 = 0x0800_0000;

const SET_KEYS: i32 = F_FLAGS | F_GID | F_GNAME | F_MODE | F_TYPE | F_UID | F_UNAME;

const DEFAULT_KEYS: i32 = F_DEV
    | F_FLAGS
    | F_GID
    | F_GNAME
    | F_SLINK
    | F_MODE
    | F_NLINK
    | F_SIZE
    | F_TIME
    | F_TYPE
    | F_UID
    | F_UNAME;

/// The POSIX 1003.2 `cksum` table (MSB-first CRC, polynomial 0x04c11db7).
const CRCTAB: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ 0x04c1_1db7
            } else {
                c << 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

#[inline]
fn compute_crc(var: u32, ch: u8) -> u32 {
    (var << 8) ^ CRCTAB[((var >> 24) ^ ch as u32) as usize]
}

/// C: `safe_char`
fn safe_char(c: u8) -> bool {
    matches!(c, 0x21 | 0x22 | 0x24..=0x3c | 0x3e..=0x5b | 0x5d..=0x7e)
}

/// C: mtree_quote
fn mtree_quote(s: &mut Vec<u8>, str_: &[u8]) {
    for &c in str_ {
        if c == 0 {
            break;
        }
        if safe_char(c) {
            s.push(c);
            continue;
        }
        s.push(b'\\');
        s.push(c / 64 + b'0');
        s.push(c / 8 % 8 + b'0');
        s.push(c % 8 + b'0');
    }
}

fn cstr(b: &[u8]) -> &[u8] {
    match b.iter().position(|&c| c == 0) {
        Some(i) => &b[..i],
        None => b,
    }
}

fn spaces(v: &mut Vec<u8>, n: isize) {
    for _ in 0..n.max(0) {
        v.push(b' ');
    }
}

struct DirInfo {
    /// The red-black tree of children, ordered by `strcmp` of the base names.
    children: BTreeMap<Vec<u8>, usize>,
    first: Option<usize>,
    last: Option<usize>,
    chnext: Option<usize>,
    virtual_: bool,
}

struct RegInfo {
    compute_sum: i32,
    crc: u32,
    mset_digest: u32,
    md5: [u8; 16],
    rmd160: [u8; 20],
    sha1: [u8; 20],
    sha256: [u8; 32],
    sha384: [u8; 48],
    sha512: [u8; 64],
}

impl Default for RegInfo {
    fn default() -> Self {
        RegInfo {
            compute_sum: 0,
            crc: 0,
            mset_digest: 0,
            md5: [0; 16],
            rmd160: [0; 20],
            sha1: [0; 20],
            sha256: [0; 32],
            sha384: [0; 48],
            sha512: [0; 64],
        }
    }
}

struct MEntry {
    parent: usize,
    dir: Option<DirInfo>,
    reg: Option<RegInfo>,

    /// `None` is the C `parentdir.s == NULL` (never assigned), `Some("")` an emptied string.
    parentdir: Option<Vec<u8>>,
    basename: Vec<u8>,
    pathname: Vec<u8>,
    symlink: Vec<u8>,
    uname: Vec<u8>,
    gname: Vec<u8>,
    fflags_text: Vec<u8>,
    nlink: u32,
    filetype: u32,
    mode: u32,
    size: i64,
    uid: i64,
    gid: i64,
    mtime: i64,
    mtime_nsec: i64,
    fflags_set: u64,
    fflags_clear: u64,
    rdevmajor: u64,
    rdevminor: u64,
    devmajor: u64,
    devminor: u64,
    ino: i64,
}

#[derive(Default)]
struct SetState {
    processing: bool,
    type_: u32,
    keys: i32,
    uid: i64,
    gid: i64,
    mode: u32,
    fflags_set: u64,
    fflags_clear: u64,
}

struct AttrCounter {
    m_entry: usize,
    count: i32,
}

#[derive(Default)]
struct AttrCounterSet {
    uid_list: Vec<AttrCounter>,
    gid_list: Vec<AttrCounter>,
    mode_list: Vec<AttrCounter>,
    flags_list: Vec<AttrCounter>,
}

/// C: attr_counter_inc / attr_counter_new for one list (`pos` is where the value was found).
fn attr_counter_inc(list: &mut Vec<AttrCounter>, pos: Option<usize>, me: usize) {
    match pos {
        Some(i) => {
            list[i].count += 1;
            if i == 0 || list[i - 1].count >= list[i].count {
                return;
            }
            let cnt = list[i].count;
            let mut pac: Option<usize> = None;
            let mut k = i;
            while k > 0 {
                k -= 1;
                if list[k].count >= cnt {
                    pac = Some(k);
                    break;
                }
            }
            let ac = list.remove(i);
            match pac {
                Some(k) => list.insert(k + 1, ac),
                None => list.insert(0, ac),
            }
        }
        None => {
            if !list.is_empty() {
                list.push(AttrCounter {
                    m_entry: me,
                    count: 1,
                });
            }
        }
    }
}

struct MtreeWriter {
    arena: Vec<MEntry>,
    mtree_entry: Option<usize>,
    root: Option<usize>,
    cur_dirent: Option<usize>,
    cur_dirstr: Vec<u8>,

    ebuf: Vec<u8>,
    buf: Vec<u8>,
    first: bool,
    entry_bytes_remaining: u64,

    set: SetState,
    acs: AttrCounterSet,
    classic: bool,
    depth: i32,

    // check sum
    compute_sum: i32,
    crc: u32,
    crc_len: u64,
    md5ctx: Option<Md5>,
    rmd160ctx: Option<Rmd160>,
    sha1ctx: Option<Sha1>,
    sha256ctx: Option<Sha256>,
    sha384ctx: Option<Sha384>,
    sha512ctx: Option<Sha512>,
    keys: i32,

    dironly: bool,
    indent: bool,
    output_global_set: bool,
}

impl MtreeWriter {
    fn new(classic: bool) -> MtreeWriter {
        MtreeWriter {
            arena: Vec::new(),
            mtree_entry: None,
            root: None,
            cur_dirent: None,
            cur_dirstr: Vec::new(),
            ebuf: Vec::new(),
            buf: Vec::new(),
            first: true,
            entry_bytes_remaining: 0,
            set: SetState::default(),
            acs: AttrCounterSet::default(),
            classic,
            depth: 0,
            compute_sum: 0,
            crc: 0,
            crc_len: 0,
            md5ctx: None,
            rmd160ctx: None,
            sha1ctx: None,
            sha256ctx: None,
            sha384ctx: None,
            sha512ctx: None,
            keys: DEFAULT_KEYS,
            dironly: false,
            indent: false,
            // Basically, mtree classic format uses '/set' global value.
            output_global_set: classic,
        }
    }

    /// Indent a line as the mtree utility does so it is readable for people. C: mtree_indent
    fn mtree_indent(&mut self) {
        let (nd, pd): (isize, isize) = if self.classic {
            if self.indent {
                (0, self.depth as isize * 4)
            } else {
                (if self.depth != 0 { 4 } else { 0 }, 0)
            }
        } else {
            (0, 0)
        };
        let e = std::mem::take(&mut self.ebuf);
        let mut fnf = true;
        let mut s = 0usize;
        let mut r = 0usize;
        let mut x: Option<usize> = None;
        while r < e.len() && e[r] == b' ' {
            r += 1;
        }
        loop {
            match e[r.min(e.len())..].iter().position(|&c| c == b' ') {
                Some(p) => r += p,
                None => break,
            }
            if fnf {
                fnf = false;
                spaces(&mut self.buf, nd + pd);
                self.buf.extend_from_slice(&e[s..r]);
                if nd + (r - s) as isize > INDENTNAMELEN {
                    self.buf.extend_from_slice(b" \\\n");
                    spaces(&mut self.buf, INDENTNAMELEN + 1 + pd);
                } else {
                    let mut i = (r - s) as isize + nd;
                    while i < INDENTNAMELEN + 1 {
                        self.buf.push(b' ');
                        i += 1;
                    }
                }
                r += 1;
                s = r;
                x = None;
                continue;
            }
            if pd + (r - s) as isize <= MAXLINELEN - 3 - INDENTNAMELEN {
                x = Some(r);
                r += 1;
            } else {
                let xx = x.unwrap_or(r);
                self.buf.extend_from_slice(&e[s..xx]);
                self.buf.extend_from_slice(b" \\\n");
                spaces(&mut self.buf, INDENTNAMELEN + 1 + pd);
                s = xx + 1;
                r = s;
                x = None;
            }
        }
        let mut s = s.min(e.len());
        if fnf {
            spaces(&mut self.buf, nd + pd);
            self.buf.extend_from_slice(&e[s..]);
            s = e.len();
        }
        if let Some(xx) = x {
            if pd + (e.len() - s) as isize > MAXLINELEN - 3 - INDENTNAMELEN {
                // Last keyword is longer.
                self.buf.extend_from_slice(&e[s..xx]);
                self.buf.extend_from_slice(b" \\\n");
                spaces(&mut self.buf, INDENTNAMELEN + 1 + pd);
                s = (xx + 1).min(e.len());
            }
        }
        self.buf.extend_from_slice(&e[s..]);
    }

    /// Write /set keyword. C: write_global
    fn write_global(&mut self) {
        let mut setstr: Vec<u8> = Vec::new();
        let mut unsetstr: Vec<u8> = Vec::new();
        let mut keys = self.keys & SET_KEYS;
        let oldkeys = self.set.keys;
        let mut effkeys = keys;
        let uid_top = self.acs.uid_list.first().map(|a| (a.m_entry, a.count));
        let gid_top = self.acs.gid_list.first().map(|a| (a.m_entry, a.count));
        let mode_top = self.acs.mode_list.first().map(|a| (a.m_entry, a.count));
        let flags_top = self.acs.flags_list.first().map(|a| (a.m_entry, a.count));
        if self.set.processing {
            // Check if the global data needs updating.
            effkeys &= !F_TYPE;
            match uid_top {
                None => effkeys &= !(F_UNAME | F_UID),
                Some((e, c)) => {
                    if oldkeys & (F_UNAME | F_UID) != 0
                        && (c < 2 || self.set.uid == self.arena[e].uid)
                    {
                        effkeys &= !(F_UNAME | F_UID);
                    }
                }
            }
            match gid_top {
                None => effkeys &= !(F_GNAME | F_GID),
                Some((e, c)) => {
                    if oldkeys & (F_GNAME | F_GID) != 0
                        && (c < 2 || self.set.gid == self.arena[e].gid)
                    {
                        effkeys &= !(F_GNAME | F_GID);
                    }
                }
            }
            match mode_top {
                None => effkeys &= !F_MODE,
                Some((e, c)) => {
                    if oldkeys & F_MODE != 0 && (c < 2 || self.set.mode == self.arena[e].mode) {
                        effkeys &= !F_MODE;
                    }
                }
            }
            match flags_top {
                None => effkeys &= !F_FLAGS,
                Some((e, c)) => {
                    if oldkeys & F_FLAGS != 0
                        && (c < 2
                            || (self.arena[e].fflags_set == self.set.fflags_set
                                && self.arena[e].fflags_clear == self.set.fflags_clear))
                    {
                        effkeys &= !F_FLAGS;
                    }
                }
            }
        } else {
            if uid_top.is_none() {
                keys &= !(F_UNAME | F_UID);
            }
            if gid_top.is_none() {
                keys &= !(F_GNAME | F_GID);
            }
            if mode_top.is_none() {
                keys &= !F_MODE;
            }
            if flags_top.is_none() {
                keys &= !F_FLAGS;
            }
        }
        if keys & effkeys & F_TYPE != 0 {
            if self.dironly {
                setstr.extend_from_slice(b" type=dir");
                self.set.type_ = AE_IFDIR;
            } else {
                setstr.extend_from_slice(b" type=file");
                self.set.type_ = AE_IFREG;
            }
        }
        if keys & effkeys & F_UNAME != 0 {
            let e = uid_top.map(|t| t.0).unwrap_or(0);
            if !self.arena[e].uname.is_empty() {
                setstr.extend_from_slice(b" uname=");
                mtree_quote(&mut setstr, &self.arena[e].uname);
            } else {
                keys &= !F_UNAME;
                if oldkeys & F_UNAME != 0 {
                    unsetstr.extend_from_slice(b" uname");
                }
            }
        }
        if keys & effkeys & F_UID != 0 {
            let e = uid_top.map(|t| t.0).unwrap_or(0);
            self.set.uid = self.arena[e].uid;
            setstr.extend_from_slice(format!(" uid={}", self.set.uid).as_bytes());
        }
        if keys & effkeys & F_GNAME != 0 {
            let e = gid_top.map(|t| t.0).unwrap_or(0);
            if !self.arena[e].gname.is_empty() {
                setstr.extend_from_slice(b" gname=");
                mtree_quote(&mut setstr, &self.arena[e].gname);
            } else {
                keys &= !F_GNAME;
                if oldkeys & F_GNAME != 0 {
                    unsetstr.extend_from_slice(b" gname");
                }
            }
        }
        if keys & effkeys & F_GID != 0 {
            let e = gid_top.map(|t| t.0).unwrap_or(0);
            self.set.gid = self.arena[e].gid;
            setstr.extend_from_slice(format!(" gid={}", self.set.gid).as_bytes());
        }
        if keys & effkeys & F_MODE != 0 {
            let e = mode_top.map(|t| t.0).unwrap_or(0);
            self.set.mode = self.arena[e].mode;
            setstr.extend_from_slice(format!(" mode={:o}", self.set.mode).as_bytes());
        }
        if keys & effkeys & F_FLAGS != 0 {
            let e = flags_top.map(|t| t.0).unwrap_or(0);
            if !self.arena[e].fflags_text.is_empty() {
                setstr.extend_from_slice(b" flags=");
                mtree_quote(&mut setstr, &self.arena[e].fflags_text);
                self.set.fflags_set = self.arena[e].fflags_set;
                self.set.fflags_clear = self.arena[e].fflags_clear;
            } else {
                keys &= !F_FLAGS;
                if oldkeys & F_FLAGS != 0 {
                    unsetstr.extend_from_slice(b" flags");
                }
            }
        }
        if !unsetstr.is_empty() {
            self.buf.extend_from_slice(b"/unset");
            self.buf.extend_from_slice(&unsetstr);
            self.buf.push(b'\n');
        }
        if !setstr.is_empty() {
            self.buf.extend_from_slice(b"/set");
            self.buf.extend_from_slice(&setstr);
            self.buf.push(b'\n');
        }
        self.set.keys = keys;
        self.set.processing = true;
    }

    /// Tabulate uid, gid, mode and fflags of a entry in order to be used for /set.
    /// C: attr_counter_set_collect
    fn attr_counter_set_collect(&mut self, me: usize) {
        let keys = self.keys;
        let (uid, gid, mode, fs, fc) = {
            let m = &self.arena[me];
            (m.uid, m.gid, m.mode, m.fflags_set, m.fflags_clear)
        };
        if keys & (F_UNAME | F_UID) != 0 {
            if self.acs.uid_list.is_empty() {
                self.acs.uid_list.push(AttrCounter {
                    m_entry: me,
                    count: 1,
                });
            } else {
                let pos = self
                    .acs
                    .uid_list
                    .iter()
                    .position(|a| self.arena[a.m_entry].uid == uid);
                attr_counter_inc(&mut self.acs.uid_list, pos, me);
            }
        }
        if keys & (F_GNAME | F_GID) != 0 {
            if self.acs.gid_list.is_empty() {
                self.acs.gid_list.push(AttrCounter {
                    m_entry: me,
                    count: 1,
                });
            } else {
                let pos = self
                    .acs
                    .gid_list
                    .iter()
                    .position(|a| self.arena[a.m_entry].gid == gid);
                attr_counter_inc(&mut self.acs.gid_list, pos, me);
            }
        }
        if keys & F_MODE != 0 {
            if self.acs.mode_list.is_empty() {
                self.acs.mode_list.push(AttrCounter {
                    m_entry: me,
                    count: 1,
                });
            } else {
                let pos = self
                    .acs
                    .mode_list
                    .iter()
                    .position(|a| self.arena[a.m_entry].mode == mode);
                attr_counter_inc(&mut self.acs.mode_list, pos, me);
            }
        }
        if keys & F_FLAGS != 0 {
            if self.acs.flags_list.is_empty() {
                self.acs.flags_list.push(AttrCounter {
                    m_entry: me,
                    count: 1,
                });
            } else {
                let pos = self.acs.flags_list.iter().position(|a| {
                    self.arena[a.m_entry].fflags_set == fs
                        && self.arena[a.m_entry].fflags_clear == fc
                });
                attr_counter_inc(&mut self.acs.flags_list, pos, me);
            }
        }
    }

    /// C: get_global_set_keys
    fn get_global_set_keys(&self, me: usize) -> i32 {
        let m = &self.arena[me];
        let mut keys = self.keys;

        // If a keyword has been set by /set, we do not need to output it.
        if self.set.keys == 0 {
            return keys; // /set is not used.
        }

        if self.set.keys & (F_GNAME | F_GID) != 0 && self.set.gid == m.gid {
            keys &= !(F_GNAME | F_GID);
        }
        if self.set.keys & (F_UNAME | F_UID) != 0 && self.set.uid == m.uid {
            keys &= !(F_UNAME | F_UID);
        }
        if self.set.keys & F_FLAGS != 0
            && self.set.fflags_set == m.fflags_set
            && self.set.fflags_clear == m.fflags_clear
        {
            keys &= !F_FLAGS;
        }
        if self.set.keys & F_MODE != 0 && self.set.mode == m.mode {
            keys &= !F_MODE;
        }

        match m.filetype {
            AE_IFLNK | AE_IFSOCK | AE_IFCHR | AE_IFBLK | AE_IFIFO => {}
            AE_IFDIR => {
                if self.set.keys & F_TYPE != 0 && self.set.type_ == AE_IFDIR {
                    keys &= !F_TYPE;
                }
            }
            _ => {
                // Handle unknown file types as regular files.
                if self.set.keys & F_TYPE != 0 && self.set.type_ == AE_IFREG {
                    keys &= !F_TYPE;
                }
            }
        }
        keys
    }

    /// C: mtree_entry_new (the filename setup is `mtree_entry_setup_filenames`)
    fn mtree_entry_new(entry: &mut Entry) -> MEntry {
        let pathname = cstr(entry.pathname().unwrap_or(b"")).to_vec();
        let (parentdir, basename) = setup_filenames(&pathname);
        let symlink = entry
            .symlink()
            .map(|s| cstr(s).to_vec())
            .unwrap_or_default();
        let nlink = entry.nlink();
        let filetype = entry.filetype();
        let mode = entry.mode() & 0o7777;
        let uid = entry.uid();
        let gid = entry.gid();
        let uname = entry.uname().map(|s| cstr(s).to_vec()).unwrap_or_default();
        let gname = entry.gname().map(|s| cstr(s).to_vec()).unwrap_or_default();
        let fflags_text = entry
            .fflags_text()
            .map(|s| cstr(s).to_vec())
            .unwrap_or_default();
        let (fflags_set, fflags_clear) = entry.fflags();
        let mut me = MEntry {
            parent: 0,
            dir: None,
            reg: None,
            parentdir,
            basename,
            pathname,
            symlink,
            uname,
            gname,
            fflags_text,
            nlink,
            filetype,
            mode,
            size: entry.size(),
            uid,
            gid,
            mtime: entry.mtime(),
            mtime_nsec: entry.mtime_nsec(),
            fflags_set,
            fflags_clear,
            rdevmajor: entry.rdevmajor(),
            rdevminor: entry.rdevminor(),
            devmajor: entry.devmajor(),
            devminor: entry.devminor(),
            ino: entry.ino(),
        };
        if me.filetype == AE_IFDIR {
            me.dir = Some(DirInfo {
                children: BTreeMap::new(),
                first: None,
                last: None,
                chnext: None,
                virtual_: false,
            });
        } else if me.filetype == AE_IFREG {
            me.reg = Some(RegInfo::default());
        }
        me
    }

    /// C: mtree_entry_create_virtual_dir
    fn create_virtual_dir(pathname: &[u8]) -> MEntry {
        let mut entry = Entry::new();
        entry.copy_pathname(pathname);
        entry.set_mode(AE_IFDIR | 0o755);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        entry.set_mtime(now, 0);
        let mut file = Self::mtree_entry_new(&mut entry);
        if let Some(d) = file.dir.as_mut() {
            d.virtual_ = true;
        }
        file
    }

    fn find_child(&self, parent: Option<usize>, name: &[u8]) -> Option<usize> {
        let p = parent?;
        self.arena[p].dir.as_ref()?.children.get(name).copied()
    }

    /// C: mtree_entry_exchange_same_entry. Returns the status (always `Warn` on success).
    fn exchange_same_entry(&mut self, ar: &mut ArchiveWrite, np: usize, file: &MEntry) -> Status {
        if (self.arena[np].mode & AE_IFMT) != (file.mode & AE_IFMT) {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Found duplicate entries for `{}' with differing file types.",
                    String::from_utf8_lossy(&self.arena[np].pathname)
                ),
            );
            return Status::Failed;
        }

        // Update the existing mtree entry's attributes by the new one's.
        let n = &mut self.arena[np];
        n.symlink = file.symlink.clone();
        n.uname = file.uname.clone();
        n.gname = file.gname.clone();
        n.fflags_text = file.fflags_text.clone();
        n.nlink = file.nlink;
        n.filetype = file.filetype;
        n.mode = file.mode;
        n.size = file.size;
        n.uid = file.uid;
        n.gid = file.gid;
        n.fflags_set = file.fflags_set;
        n.fflags_clear = file.fflags_clear;
        n.mtime = file.mtime;
        n.mtime_nsec = file.mtime_nsec;
        n.rdevmajor = file.rdevmajor;
        n.rdevminor = file.rdevminor;
        n.devmajor = file.devmajor;
        n.devminor = file.devminor;
        n.ino = file.ino;

        Status::Warn
    }

    /// The `same_entry:` tail of mtree_entry_tree_add.
    fn same_entry(
        &mut self,
        ar: &mut ArchiveWrite,
        np: usize,
        file: MEntry,
    ) -> (Status, Option<usize>) {
        let r = self.exchange_same_entry(ar, np, &file);
        if r < Status::Warn {
            return (r, None);
        }
        if let Some(d) = self.arena[np].dir.as_mut() {
            d.virtual_ = false;
        }
        (Status::Warn, Some(np))
    }

    /// Add a new entry into the tree. Returns the status and the arena index that now represents
    /// the entry. C: mtree_entry_tree_add
    fn tree_add(&mut self, ar: &mut ArchiveWrite, mut file: MEntry) -> (Status, Option<usize>) {
        let pd_len = file.parentdir.as_ref().map_or(0, |p| p.len());
        if pd_len == 0 && file.basename == b"." {
            let idx = self.arena.len();
            file.parent = idx;
            if let Some(np) = self.root {
                return self.same_entry(ar, np, file);
            }
            self.root = Some(idx);
            self.arena.push(file);
            return (Status::Ok, Some(idx));
        }

        if pd_len == 0 {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Internal programming error in generating canonical name for {}",
                    String::from_utf8_lossy(&file.pathname)
                ),
            );
            return (Status::Failed, None);
        }

        let pd: Vec<u8> = file.parentdir.clone().unwrap_or_default();
        let g = |i: usize| pd.get(i).copied().unwrap_or(0);

        // If the path of the parent directory of `file' entry is the same as the path of
        // `cur_dirent', add `file' entry to `cur_dirent'.
        if self.cur_dirstr.len() == pd.len() && self.cur_dirstr == pd {
            if let Some(cd) = self.cur_dirent {
                let existing = self.arena[cd]
                    .dir
                    .as_ref()
                    .and_then(|d| d.children.get(&file.basename).copied());
                if let Some(np) = existing {
                    // There is the same name in the tree.
                    return self.same_entry(ar, np, file);
                }
                let idx = self.arena.len();
                file.parent = cd;
                if let Some(d) = self.arena[cd].dir.as_mut() {
                    d.children.insert(file.basename.clone(), idx);
                }
                self.arena.push(file);
                return (Status::Ok, Some(idx));
            }
        }

        let mut dent = self.root;
        let mut fnp = 0usize;
        let mut np: Option<usize>;
        let mut l: isize;
        loop {
            l = get_path_component(&pd[fnp.min(pd.len())..]);
            if l == 0 {
                np = None;
                break;
            }
            if l < 0 {
                ar.set_error(ARCHIVE_ERRNO_MISC, "A name buffer is too small");
                return (Status::Fatal, None);
            }
            let lu = l as usize;
            let name = &pd[fnp..fnp + lu];
            if lu == 1 && name[0] == b'.' && dent.is_some() && dent == self.root {
                fnp += lu;
                if g(fnp) == b'/' {
                    fnp += 1;
                }
                continue;
            }

            np = self.find_child(dent, name);
            if np.is_none() || g(fnp) == 0 {
                break;
            }
            let n = np.unwrap();

            // Find next sub directory.
            if self.arena[n].dir.is_none() {
                // NOT a directory!
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "`{}' is not a directory, we cannot insert `{}' ",
                        String::from_utf8_lossy(&self.arena[n].pathname),
                        String::from_utf8_lossy(&file.pathname)
                    ),
                );
                return (Status::Failed, None);
            }
            fnp += lu;
            if g(fnp) == b'/' {
                fnp += 1;
            }
            dent = np;
        }
        if np.is_none() {
            // Create virtual parent directories.
            while g(fnp) != 0 {
                let end = (fnp as isize + l).max(0) as usize;
                let mut as_: Vec<u8> = pd[..end.min(pd.len())].to_vec();
                if as_.last() == Some(&b'/') {
                    as_.pop();
                }
                let mut vp = Self::create_virtual_dir(&as_);
                let vidx = self.arena.len();
                if vp.pathname == b"." {
                    vp.parent = vidx;
                    self.root = Some(vidx);
                    self.arena.push(vp);
                } else {
                    let d = match dent {
                        Some(d) => d,
                        None => return (Status::Failed, None),
                    };
                    vp.parent = d;
                    let key = vp.basename.clone();
                    self.arena.push(vp);
                    if let Some(di) = self.arena[d].dir.as_mut() {
                        di.children.entry(key).or_insert(vidx);
                    }
                }
                np = Some(vidx);

                fnp += l.max(0) as usize;
                if g(fnp) == b'/' {
                    fnp += 1;
                }
                l = get_path_component(&pd[fnp.min(pd.len())..]);
                if l < 0 {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "A name buffer is too small");
                    return (Status::Fatal, None);
                }
                dent = np;
            }

            // Found out the parent directory where `file' can be inserted.
            let dent = match dent {
                Some(d) => d,
                None => return (Status::Failed, None),
            };
            self.cur_dirent = Some(dent);
            self.cur_dirstr.clear();
            {
                let d = &self.arena[dent];
                let dpl = d.parentdir.as_ref().map_or(0, |p| p.len());
                if dpl + d.basename.len() != 0 {
                    if dpl > 0 {
                        let p = d.parentdir.clone().unwrap_or_default();
                        self.cur_dirstr.extend_from_slice(&p);
                        self.cur_dirstr.push(b'/');
                    }
                    let b = self.arena[dent].basename.clone();
                    self.cur_dirstr.extend_from_slice(&b);
                }
            }

            let existing = self.arena[dent]
                .dir
                .as_ref()
                .and_then(|d| d.children.get(&file.basename).copied());
            if let Some(np) = existing {
                return self.same_entry(ar, np, file);
            }
            let idx = self.arena.len();
            file.parent = dent;
            if let Some(d) = self.arena[dent].dir.as_mut() {
                d.children.insert(file.basename.clone(), idx);
            }
            self.arena.push(file);
            return (Status::Ok, Some(idx));
        }

        self.same_entry(ar, np.unwrap(), file)
    }

    /// C: write_mtree_entry
    fn write_mtree_entry(&mut self, ar: &mut ArchiveWrite, me: usize) -> Status {
        if self.arena[me].dir.is_some() {
            if self.classic {
                // Output a comment line to describe the full pathname of the entry as mtree
                // utility does while generating classic format.
                if !self.dironly {
                    self.buf.push(b'\n');
                }
                let m = &self.arena[me];
                match &m.parentdir {
                    Some(pd) => {
                        self.buf.extend_from_slice(b"# ");
                        self.buf.extend_from_slice(pd);
                        self.buf.push(b'/');
                        self.buf.extend_from_slice(&m.basename);
                        self.buf.push(b'\n');
                    }
                    None => {
                        self.buf.extend_from_slice(b"# ");
                        self.buf.extend_from_slice(&m.basename);
                        self.buf.push(b'\n');
                    }
                }
            }
            if self.output_global_set {
                self.write_global();
            }
        }
        self.ebuf.clear();
        let mut str_: Vec<u8> = Vec::new();

        {
            let m = &self.arena[me];
            if !self.classic {
                if let Some(pd) = &m.parentdir {
                    // If generating format is not classic one(v1), output a full pathname.
                    mtree_quote(&mut str_, pd);
                    str_.push(b'/');
                }
            }
            mtree_quote(&mut str_, &m.basename);
        }

        let keys = self.get_global_set_keys(me);
        let m = &self.arena[me];
        if keys & F_NLINK != 0 && m.nlink != 1 && m.filetype != AE_IFDIR {
            str_.extend_from_slice(format!(" nlink={}", m.nlink).as_bytes());
        }

        if keys & F_GNAME != 0 && !m.gname.is_empty() {
            str_.extend_from_slice(b" gname=");
            mtree_quote(&mut str_, &m.gname);
        }
        if keys & F_UNAME != 0 && !m.uname.is_empty() {
            str_.extend_from_slice(b" uname=");
            mtree_quote(&mut str_, &m.uname);
        }
        if keys & F_FLAGS != 0 {
            if !m.fflags_text.is_empty() {
                str_.extend_from_slice(b" flags=");
                mtree_quote(&mut str_, &m.fflags_text);
            } else if self.set.processing && self.set.keys & F_FLAGS != 0 {
                // Overwrite the global parameter.
                str_.extend_from_slice(b" flags=none");
            }
        }
        if keys & F_TIME != 0 {
            str_.extend_from_slice(format!(" time={}.{}", m.mtime, m.mtime_nsec).as_bytes());
        }
        if keys & F_MODE != 0 {
            str_.extend_from_slice(format!(" mode={:o}", m.mode).as_bytes());
        }
        if keys & F_GID != 0 {
            str_.extend_from_slice(format!(" gid={}", m.gid).as_bytes());
        }
        if keys & F_UID != 0 {
            str_.extend_from_slice(format!(" uid={}", m.uid).as_bytes());
        }

        if keys & F_INO != 0 {
            str_.extend_from_slice(format!(" inode={}", m.ino).as_bytes());
        }
        if keys & F_RESDEV != 0 {
            str_.extend_from_slice(
                format!(" resdevice=native,{},{}", m.devmajor, m.devminor).as_bytes(),
            );
        }

        match m.filetype {
            AE_IFLNK => {
                if keys & F_TYPE != 0 {
                    str_.extend_from_slice(b" type=link");
                }
                if keys & F_SLINK != 0 {
                    str_.extend_from_slice(b" link=");
                    mtree_quote(&mut str_, &m.symlink);
                }
            }
            AE_IFSOCK => {
                if keys & F_TYPE != 0 {
                    str_.extend_from_slice(b" type=socket");
                }
            }
            AE_IFCHR => {
                if keys & F_TYPE != 0 {
                    str_.extend_from_slice(b" type=char");
                }
                if keys & F_DEV != 0 {
                    str_.extend_from_slice(
                        format!(" device=native,{},{}", m.rdevmajor, m.rdevminor).as_bytes(),
                    );
                }
            }
            AE_IFBLK => {
                if keys & F_TYPE != 0 {
                    str_.extend_from_slice(b" type=block");
                }
                if keys & F_DEV != 0 {
                    str_.extend_from_slice(
                        format!(" device=native,{},{}", m.rdevmajor, m.rdevminor).as_bytes(),
                    );
                }
            }
            AE_IFDIR => {
                if keys & F_TYPE != 0 {
                    str_.extend_from_slice(b" type=dir");
                }
            }
            AE_IFIFO => {
                if keys & F_TYPE != 0 {
                    str_.extend_from_slice(b" type=fifo");
                }
            }
            _ => {
                // Handle unknown file types as regular files.
                if keys & F_TYPE != 0 {
                    str_.extend_from_slice(b" type=file");
                }
                if keys & F_SIZE != 0 {
                    str_.extend_from_slice(format!(" size={}", m.size).as_bytes());
                }
            }
        }

        // Write a bunch of sum.
        if let Some(reg) = &m.reg {
            sum_write(&mut str_, reg);
        }

        str_.push(b'\n');
        if self.indent || self.classic {
            self.ebuf = str_;
            self.mtree_indent();
        } else {
            self.buf.extend_from_slice(&str_);
        }

        self.flush_if_large(ar)
    }

    fn flush_if_large(&mut self, ar: &mut ArchiveWrite) -> Status {
        if self.buf.len() > 32768 {
            let ret = ar.write_output(&self.buf);
            self.buf.clear();
            ret
        } else {
            Status::Ok
        }
    }

    /// C: write_dot_dot_entry
    fn write_dot_dot_entry(&mut self, ar: &mut ArchiveWrite, n: usize) -> Status {
        if let Some(pd) = self.arena[n].parentdir.clone() {
            if self.indent {
                let pdn = self.depth as isize * 4;
                spaces(&mut self.buf, pdn);
            }
            self.buf.extend_from_slice(b"# ");
            self.buf.extend_from_slice(&pd);
            self.buf.push(b'/');
            let b = self.arena[n].basename.clone();
            self.buf.extend_from_slice(&b);
            self.buf.push(b'\n');
        }

        let dd: &[u8] = if self.dironly { b"..\n" } else { b"..\n\n" };
        if self.indent {
            self.ebuf.clear();
            self.ebuf.extend_from_slice(dd);
            self.mtree_indent();
        } else {
            self.buf.extend_from_slice(dd);
        }

        self.flush_if_large(ar)
    }

    /// Write mtree entries saved at attr_counter_set_collect() function.
    /// C: write_mtree_entry_tree
    fn write_mtree_entry_tree(&mut self, ar: &mut ArchiveWrite) -> Status {
        let mut np = match self.root {
            Some(r) => r,
            None => return Status::Ok,
        };
        loop {
            let kids: Vec<usize> = self.arena[np]
                .dir
                .as_ref()
                .map(|d| d.children.values().copied().collect())
                .unwrap_or_default();
            if self.output_global_set {
                // Collect attribute information to know which value is frequently used among
                // the children.
                self.acs = AttrCounterSet::default();
                for &e in &kids {
                    self.attr_counter_set_collect(e);
                }
            }
            let virt = self.arena[np].dir.as_ref().is_some_and(|d| d.virtual_);
            if !virt || self.classic {
                let ret = self.write_mtree_entry(ar, np);
                if ret != Status::Ok {
                    return Status::Fatal;
                }
            } else if self.output_global_set {
                // Whenever output_global_set is enabled output global value(/set keywords) even
                // if the directory entry is not allowed to be written because the global values
                // can be used for the children.
                self.write_global();
            }
            // Output the attribute of all files except directory files.
            self.depth += 1;
            for &e in &kids {
                if self.arena[e].dir.is_some() {
                    // mtree_entry_add_child_tail
                    if let Some(d) = self.arena[e].dir.as_mut() {
                        d.chnext = None;
                    }
                    let last = self.arena[np].dir.as_ref().and_then(|d| d.last);
                    match last {
                        Some(l) => {
                            if let Some(d) = self.arena[l].dir.as_mut() {
                                d.chnext = Some(e);
                            }
                        }
                        None => {
                            if let Some(d) = self.arena[np].dir.as_mut() {
                                d.first = Some(e);
                            }
                        }
                    }
                    if let Some(d) = self.arena[np].dir.as_mut() {
                        d.last = Some(e);
                    }
                } else {
                    let ret = self.write_mtree_entry(ar, e);
                    if ret != Status::Ok {
                        return Status::Fatal;
                    }
                }
            }
            self.depth -= 1;

            let first = self.arena[np].dir.as_ref().and_then(|d| d.first);
            if let Some(f) = first {
                // Descend the tree.
                np = f;
                if self.indent {
                    self.depth += 1;
                }
                continue;
            } else if self.classic {
                // While printing mtree classic, if there are not any directory files(except "."
                // and "..") in the directory, output two dots ".." as returning the parent
                // directory.
                let ret = self.write_dot_dot_entry(ar, np);
                if ret != Status::Ok {
                    return Status::Fatal;
                }
            }

            while np != self.arena[np].parent {
                let chnext = self.arena[np].dir.as_ref().and_then(|d| d.chnext);
                match chnext {
                    None => {
                        // Ascend the tree; go back to the parent.
                        if self.indent {
                            self.depth -= 1;
                        }
                        if self.classic {
                            let p = self.arena[np].parent;
                            let ret = self.write_dot_dot_entry(ar, p);
                            if ret != Status::Ok {
                                return Status::Fatal;
                            }
                        }
                        np = self.arena[np].parent;
                    }
                    Some(n) => {
                        // Switch to next mtree entry in the directory.
                        np = n;
                        break;
                    }
                }
            }
            if np == self.arena[np].parent {
                break;
            }
        }
        Status::Ok
    }

    /// C: sum_init
    fn sum_init(&mut self) {
        self.compute_sum = 0;

        if self.keys & F_CKSUM != 0 {
            self.compute_sum |= F_CKSUM;
            self.crc = 0;
            self.crc_len = 0;
        }
        if self.keys & F_MD5 != 0 {
            self.md5ctx = Some(Md5::new());
            self.compute_sum |= F_MD5;
        }
        if self.keys & F_RMD160 != 0 {
            self.rmd160ctx = Some(Rmd160::new());
            self.compute_sum |= F_RMD160;
        }
        if self.keys & F_SHA1 != 0 {
            self.sha1ctx = Some(Sha1::new());
            self.compute_sum |= F_SHA1;
        }
        if self.keys & F_SHA256 != 0 {
            self.sha256ctx = Some(Sha256::new());
            self.compute_sum |= F_SHA256;
        }
        if self.keys & F_SHA384 != 0 {
            self.sha384ctx = Some(Sha384::new());
            self.compute_sum |= F_SHA384;
        }
        if self.keys & F_SHA512 != 0 {
            self.sha512ctx = Some(Sha512::new());
            self.compute_sum |= F_SHA512;
        }
    }

    /// C: sum_update
    fn sum_update(&mut self, buff: &[u8]) {
        if self.compute_sum & F_CKSUM != 0 {
            // Compute a POSIX 1003.2 checksum
            for &c in buff {
                self.crc = compute_crc(self.crc, c);
            }
            self.crc_len = self.crc_len.wrapping_add(buff.len() as u64);
        }
        let me = self.mtree_entry;
        let mut clear = 0u32;
        if self.compute_sum & F_MD5 != 0 {
            if let Some(c) = self.md5ctx.as_mut() {
                c.update(buff);
            }
            clear |= AE_MSET_DIGEST_MD5;
        }
        if self.compute_sum & F_RMD160 != 0 {
            if let Some(c) = self.rmd160ctx.as_mut() {
                c.update(buff);
            }
            clear |= AE_MSET_DIGEST_RMD160;
        }
        if self.compute_sum & F_SHA1 != 0 {
            if let Some(c) = self.sha1ctx.as_mut() {
                c.update(buff);
            }
            clear |= AE_MSET_DIGEST_SHA1;
        }
        if self.compute_sum & F_SHA256 != 0 {
            if let Some(c) = self.sha256ctx.as_mut() {
                c.update(buff);
            }
            clear |= AE_MSET_DIGEST_SHA256;
        }
        if self.compute_sum & F_SHA384 != 0 {
            if let Some(c) = self.sha384ctx.as_mut() {
                c.update(buff);
            }
            clear |= AE_MSET_DIGEST_SHA384;
        }
        if self.compute_sum & F_SHA512 != 0 {
            if let Some(c) = self.sha512ctx.as_mut() {
                c.update(buff);
            }
            clear |= AE_MSET_DIGEST_SHA512;
        }
        if clear != 0 {
            if let Some(reg) = me.and_then(|m| self.arena[m].reg.as_mut()) {
                reg.mset_digest &= !clear;
            }
        }
    }

    /// C: sum_final
    fn sum_final(&mut self, me: usize) {
        let compute_sum = self.compute_sum;
        let mut crc = self.crc;
        if compute_sum & F_CKSUM != 0 {
            // Include the length of the file.
            let mut len = self.crc_len;
            while len != 0 {
                crc = compute_crc(crc, (len & 0xff) as u8);
                len >>= 8;
            }
            self.crc = crc;
        }
        let md5 = self.md5ctx.as_mut().map(|c| c.finalize());
        let rmd = self.rmd160ctx.as_mut().map(|c| c.finalize());
        let sha1 = self.sha1ctx.as_mut().map(|c| c.finalize());
        let sha256 = self.sha256ctx.as_mut().map(|c| c.finalize());
        let sha384 = self.sha384ctx.as_mut().map(|c| c.finalize());
        let sha512 = self.sha512ctx.as_mut().map(|c| c.finalize());
        let reg = match self.arena[me].reg.as_mut() {
            Some(r) => r,
            None => return,
        };
        if compute_sum & F_CKSUM != 0 {
            reg.crc = !crc;
        }
        if compute_sum & F_MD5 != 0 && reg.mset_digest & AE_MSET_DIGEST_MD5 == 0 {
            if let Some(d) = md5 {
                reg.md5.copy_from_slice(d.as_ref());
            }
        }
        if compute_sum & F_RMD160 != 0 && reg.mset_digest & AE_MSET_DIGEST_RMD160 == 0 {
            if let Some(d) = rmd {
                reg.rmd160.copy_from_slice(d.as_ref());
            }
        }
        if compute_sum & F_SHA1 != 0 && reg.mset_digest & AE_MSET_DIGEST_SHA1 == 0 {
            if let Some(d) = sha1 {
                reg.sha1.copy_from_slice(d.as_ref());
            }
        }
        if compute_sum & F_SHA256 != 0 && reg.mset_digest & AE_MSET_DIGEST_SHA256 == 0 {
            if let Some(d) = sha256 {
                reg.sha256.copy_from_slice(d.as_ref());
            }
        }
        if compute_sum & F_SHA384 != 0 && reg.mset_digest & AE_MSET_DIGEST_SHA384 == 0 {
            if let Some(d) = sha384 {
                reg.sha384.copy_from_slice(d.as_ref());
            }
        }
        if compute_sum & F_SHA512 != 0 && reg.mset_digest & AE_MSET_DIGEST_SHA512 == 0 {
            if let Some(d) = sha512 {
                reg.sha512.copy_from_slice(d.as_ref());
            }
        }
        // Save what types of sum are computed.
        reg.compute_sum = compute_sum;
    }
}

/// C: get_path_component. Returns the length of the first component, 0 if there is none, -1
/// if it does not fit the name buffer (`NAME_MAX + 1` bytes).
fn get_path_component(fn_: &[u8]) -> isize {
    let l = match fn_.iter().position(|&c| c == b'/') {
        None => {
            if fn_.is_empty() {
                return 0;
            }
            fn_.len()
        }
        Some(p) => p,
    };
    if l > 255 {
        return -1;
    }
    l as isize
}

/// Generate a parent directory name and a base name from a pathname.
/// C: mtree_entry_setup_filenames
fn setup_filenames(pathname: &[u8]) -> (Option<Vec<u8>>, Vec<u8>) {
    if pathname == b"." {
        return (None, b".".to_vec());
    }
    let mut d: Vec<u8> = pathname.to_vec();
    let at = |d: &Vec<u8>, i: usize| d.get(i).copied().unwrap_or(0);

    // Remove leading '/' and '../' elements
    let mut p = 0usize;
    while at(&d, p) != 0 {
        if d[p] == b'/' {
            p += 1;
        } else if d[p] != b'.' {
            break;
        } else if at(&d, p + 1) == b'.' && at(&d, p + 2) == b'/' {
            p += 3;
        } else {
            break;
        }
    }
    if p != 0 {
        d.drain(..p);
    }
    // Remove "/","/." and "/.." elements from tail.
    while !d.is_empty() {
        let ll = d.len();
        if d[d.len() - 1] == b'/' {
            d.pop();
        }
        let len = d.len();
        if len > 1 && d[len - 2] == b'/' && d[len - 1] == b'.' {
            d.truncate(len - 2);
        }
        let len = d.len();
        if len > 2 && d[len - 3] == b'/' && d[len - 2] == b'.' && d[len - 1] == b'.' {
            d.truncate(len - 3);
        }
        if ll == d.len() {
            break;
        }
    }
    let mut p = 0usize;
    while p < d.len() {
        if d[p] == b'/' {
            if at(&d, p + 1) == b'/' {
                // Convert '//' --> '/'
                d.remove(p);
            } else if at(&d, p + 1) == b'.' && at(&d, p + 2) == b'/' {
                // Convert '/./' --> '/'
                d.drain(p..p + 2);
            } else if at(&d, p + 1) == b'.' && at(&d, p + 2) == b'.' && at(&d, p + 3) == b'/' {
                // Convert 'dir/dir1/../dir2/' --> 'dir/dir2/'
                let mut rp = p as isize - 1;
                while rp >= 0 {
                    if d[rp as usize] == b'/' {
                        break;
                    }
                    rp -= 1;
                }
                if rp > 0 {
                    let tail = d[p + 3..].to_vec();
                    d.truncate(rp as usize);
                    d.extend_from_slice(&tail);
                    p = rp as usize;
                } else {
                    let tail = d[p + 4..].to_vec();
                    d = tail;
                    p = 0;
                }
            } else {
                p += 1;
            }
        } else {
            p += 1;
        }
    }

    // Add "./" prefix.
    if d != b"." && !d.starts_with(b"./") {
        let mut nd = b"./".to_vec();
        nd.extend_from_slice(&d);
        d = nd;
    }

    // Find out the position which points to the last position of path separator('/').
    match d.iter().rposition(|&c| c == b'/') {
        None => {
            // The pathname doesn't have a parent directory.
            (Some(Vec::new()), d)
        }
        Some(slash) => {
            let base = d[slash + 1..].to_vec();
            d.truncate(slash);
            (Some(d), base)
        }
    }
}

fn strappend_bin(s: &mut Vec<u8>, bin: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bin {
        s.push(HEX[(b >> 4) as usize]);
        s.push(HEX[(b & 0x0f) as usize]);
    }
}

/// C: sum_write
fn sum_write(str_: &mut Vec<u8>, reg: &RegInfo) {
    if reg.compute_sum & F_CKSUM != 0 {
        str_.extend_from_slice(format!(" cksum={}", reg.crc).as_bytes());
    }
    if reg.compute_sum & F_MD5 != 0 {
        str_.extend_from_slice(b" md5digest=");
        strappend_bin(str_, &reg.md5);
    }
    if reg.compute_sum & F_RMD160 != 0 {
        str_.extend_from_slice(b" rmd160digest=");
        strappend_bin(str_, &reg.rmd160);
    }
    if reg.compute_sum & F_SHA1 != 0 {
        str_.extend_from_slice(b" sha1digest=");
        strappend_bin(str_, &reg.sha1);
    }
    if reg.compute_sum & F_SHA256 != 0 {
        str_.extend_from_slice(b" sha256digest=");
        strappend_bin(str_, &reg.sha256);
    }
    if reg.compute_sum & F_SHA384 != 0 {
        str_.extend_from_slice(b" sha384digest=");
        strappend_bin(str_, &reg.sha384);
    }
    if reg.compute_sum & F_SHA512 != 0 {
        str_.extend_from_slice(b" sha512digest=");
        strappend_bin(str_, &reg.sha512);
    }
}

/// C: mtree_copy_ae_digests
fn mtree_copy_ae_digests(reg: &mut RegInfo, entry: &Entry, compute_sum: i32) {
    reg.compute_sum = compute_sum;
    reg.mset_digest = entry.mset_digest();

    if reg.compute_sum & F_MD5 != 0 && reg.mset_digest & AE_MSET_DIGEST_MD5 != 0 {
        if let Some(d) = entry.digest(ARCHIVE_ENTRY_DIGEST_MD5) {
            reg.md5.copy_from_slice(d);
        }
    }
    if reg.compute_sum & F_RMD160 != 0 && reg.mset_digest & AE_MSET_DIGEST_RMD160 != 0 {
        if let Some(d) = entry.digest(ARCHIVE_ENTRY_DIGEST_RMD160) {
            reg.rmd160.copy_from_slice(d);
        }
    }
    if reg.compute_sum & F_SHA1 != 0 && reg.mset_digest & AE_MSET_DIGEST_SHA1 != 0 {
        if let Some(d) = entry.digest(ARCHIVE_ENTRY_DIGEST_SHA1) {
            reg.sha1.copy_from_slice(d);
        }
    }
    if reg.compute_sum & F_SHA256 != 0 && reg.mset_digest & AE_MSET_DIGEST_SHA256 != 0 {
        if let Some(d) = entry.digest(ARCHIVE_ENTRY_DIGEST_SHA256) {
            reg.sha256.copy_from_slice(d);
        }
    }
    if reg.compute_sum & F_SHA384 != 0 && reg.mset_digest & AE_MSET_DIGEST_SHA384 != 0 {
        if let Some(d) = entry.digest(ARCHIVE_ENTRY_DIGEST_SHA384) {
            reg.sha384.copy_from_slice(d);
        }
    }
    if reg.compute_sum & F_SHA512 != 0 && reg.mset_digest & AE_MSET_DIGEST_SHA512 != 0 {
        if let Some(d) = entry.digest(ARCHIVE_ENTRY_DIGEST_SHA512) {
            reg.sha512.copy_from_slice(d);
        }
    }
}

impl FormatWriter for MtreeWriter {
    /// C: archive_write_mtree_options
    fn options(
        &mut self,
        _ar: &mut ArchiveWrite,
        key: &str,
        value: Option<&str>,
    ) -> Option<Status> {
        let mut keybit: i32 = 0;
        match key.as_bytes().first().copied().unwrap_or(0) {
            b'a' => {
                if key == "all" {
                    keybit = !0;
                }
            }
            b'c' => {
                if key == "cksum" {
                    keybit = F_CKSUM;
                }
            }
            b'd' => {
                if key == "device" {
                    keybit = F_DEV;
                } else if key == "dironly" {
                    self.dironly = value.is_some();
                    return Some(Status::Ok);
                }
            }
            b'f' => {
                if key == "flags" {
                    keybit = F_FLAGS;
                }
            }
            b'g' => {
                if key == "gid" {
                    keybit = F_GID;
                } else if key == "gname" {
                    keybit = F_GNAME;
                }
            }
            b'i' => {
                if key == "indent" {
                    self.indent = value.is_some();
                    return Some(Status::Ok);
                } else if key == "inode" {
                    keybit = F_INO;
                }
            }
            b'l' => {
                if key == "link" {
                    keybit = F_SLINK;
                }
            }
            b'm' => {
                if key == "md5" || key == "md5digest" {
                    keybit = F_MD5;
                }
                if key == "mode" {
                    keybit = F_MODE;
                }
            }
            b'n' => {
                if key == "nlink" {
                    keybit = F_NLINK;
                }
            }
            b'r' => {
                if key == "resdevice" {
                    keybit = F_RESDEV;
                } else if key == "ripemd160digest" || key == "rmd160" || key == "rmd160digest" {
                    keybit = F_RMD160;
                }
            }
            b's' => {
                if key == "sha1" || key == "sha1digest" {
                    keybit = F_SHA1;
                }
                if key == "sha256" || key == "sha256digest" {
                    keybit = F_SHA256;
                }
                if key == "sha384" || key == "sha384digest" {
                    keybit = F_SHA384;
                }
                if key == "sha512" || key == "sha512digest" {
                    keybit = F_SHA512;
                }
                if key == "size" {
                    keybit = F_SIZE;
                }
            }
            b't' => {
                if key == "time" {
                    keybit = F_TIME;
                } else if key == "type" {
                    keybit = F_TYPE;
                }
            }
            b'u' => {
                if key == "uid" {
                    keybit = F_UID;
                } else if key == "uname" {
                    keybit = F_UNAME;
                } else if key == "use-set" {
                    self.output_global_set = value.is_some();
                    return Some(Status::Ok);
                }
            }
            _ => {}
        }
        if keybit != 0 {
            if value.is_some() {
                self.keys |= keybit;
            } else {
                self.keys &= !keybit;
            }
            return Some(Status::Ok);
        }

        // Note: The "warn" return is just to inform the options supervisor that we didn't handle
        // it. It will generate a suitable error if no one used this option.
        Some(Status::Warn)
    }

    /// C: archive_write_mtree_header
    fn write_header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        if self.first {
            self.first = false;
            self.buf.extend_from_slice(b"#mtree\n");
            if self.keys & SET_KEYS == 0 {
                self.output_global_set = false; // Disabled.
            }
        }

        self.entry_bytes_remaining = entry.size() as u64;

        // While directory only mode, we do not handle non directory files.
        if self.dironly && entry.filetype() != AE_IFDIR {
            return Status::Ok;
        }

        let me = Self::mtree_entry_new(entry);
        let r2 = Status::Ok;
        let (r, idx) = self.tree_add(ar, me);
        if r < Status::Warn {
            return r;
        }
        let idx = match idx {
            Some(i) => i,
            None => return Status::Fatal,
        };
        self.mtree_entry = Some(idx);

        // If the current file is a regular file, we have to compute the sum of its content.
        // Initialize a bunch of checksum context.
        if self.arena[idx].reg.is_some() {
            self.sum_init();
            // honor archive_entry_set_digest() calls. These values will be overwritten if
            // archive_write_mtree_data() is called
            let cs = self.compute_sum;
            if let Some(reg) = self.arena[idx].reg.as_mut() {
                mtree_copy_ae_digests(reg, entry, cs);
            }
        }

        r2
    }

    /// C: archive_write_mtree_data
    fn write_data(&mut self, _ar: &mut ArchiveWrite, data: &[u8]) -> isize {
        let mut n = data.len();
        if n as u64 > self.entry_bytes_remaining {
            n = self.entry_bytes_remaining as usize;
        }
        self.entry_bytes_remaining -= n as u64;

        // We don't need to compute a regular file sum
        let me = match self.mtree_entry {
            None => return n as isize,
            Some(m) => m,
        };

        if self.arena[me].filetype == AE_IFREG && self.arena[me].reg.is_some() {
            self.sum_update(&data[..n]);
        }

        n as isize
    }

    /// C: archive_write_mtree_finish_entry
    fn finish_entry(&mut self, _ar: &mut ArchiveWrite) -> Status {
        let me = match self.mtree_entry.take() {
            None => return Status::Ok,
            Some(m) => m,
        };
        if self.arena[me].reg.is_some() {
            self.sum_final(me);
        }
        Status::Ok
    }

    /// C: archive_write_mtree_close
    fn close(&mut self, ar: &mut ArchiveWrite) -> Status {
        if self.root.is_some() {
            let ret = self.write_mtree_entry_tree(ar);
            if ret != Status::Ok {
                return Status::Fatal;
            }
        }

        ar.set_bytes_in_last_block(1);

        ar.write_output(&self.buf)
    }

    fn free(&mut self, _ar: &mut ArchiveWrite) -> Status {
        self.arena.clear();
        Status::Ok
    }
}

/// C: archive_write_set_format_mtree_default (static, takes the caller's name)
fn set_format_mtree_default_impl(ar: &mut ArchiveWrite, fn_name: &str, classic: bool) -> Status {
    check_magic!(ar, ARCHIVE_WRITE_MAGIC, ARCHIVE_STATE_NEW, fn_name);

    ar.install_format(
        FormatInfo {
            name: "mtree",
            format: ARCHIVE_FORMAT_MTREE,
            format_name: "mtree",
        },
        Box::new(MtreeWriter::new(classic)),
    );
    Status::Ok
}

/// C: `archive_write_set_format_mtree_default` (the shared body; reports as `archive_write_set_format_mtree`)
pub fn set_format_mtree_default(ar: &mut ArchiveWrite) -> Status {
    set_format_mtree_default_impl(ar, "archive_write_set_format_mtree", false)
}

/// C: `archive_write_set_format_mtree`
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    set_format_mtree_default_impl(ar, "archive_write_set_format_mtree", false)
}

/// C: `archive_write_set_format_mtree_classic`
pub fn set_format_mtree_classic(ar: &mut ArchiveWrite) -> Status {
    // Set to output a mtree archive in classic format.
    set_format_mtree_default_impl(ar, "archive_write_set_format_mtree_classic", true)
}
