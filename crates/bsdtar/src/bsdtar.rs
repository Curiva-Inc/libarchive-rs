//! `struct bsdtar` and the option constants.
//!
//! C: tar/bsdtar.h
//!
//! Shared-state design: the C passes `struct bsdtar *` everywhere and hands it to libarchive as
//! callback client data.  Here `Bsdtar` is owned by `main` and passed as `&mut self`, so no
//! `Rc<RefCell<Bsdtar>>` is required.  The pieces that must be shared with libarchive objects
//! are:
//!   * the match object: `Rc<RefCell<ArchiveMatch>>` (`matching`);
//!   * a small `Rc<RefCell<ProgressData>>` (see read.rs) updated by the extract loop, read by the
//!     extract progress callback.
//!
//! DEVIATION: the real `ArchiveReadDisk` callbacks only receive `&Archive`, so they cannot call
//! `descend`; the C `excluded_callback` / `metadata_filter` are therefore applied by
//! `Bsdtar::filter_disk_entry` (write.rs) to each entry returned by the walker, and
//! `set_matching` / `set_metadata_filter_callback` are not used.

use crate::creation_set::CreationSet;
use crate::subst::Substitution;
use libarchive_fe::api::*;
use std::cell::RefCell;
use std::fs::File;
use std::rc::Rc;

// C: tar/bsdtar.h:14
pub const DEFAULT_BYTES_PER_BLOCK: i32 = 20 * 512;
pub const ENV_READER_OPTIONS: &str = "TAR_READER_OPTIONS";
pub const ENV_WRITER_OPTIONS: &str = "TAR_WRITER_OPTIONS";
pub const IGNORE_WRONG_MODULE_NAME: &str = "__ignore_wrong_module_name__,";
pub const BSDTAR_VERSION_STRING: &str = "3.8.4";

// archive.h ARCHIVE_MATCH_* flags (not exported by the `archive` crate outside archive_match).
pub const ARCHIVE_MATCH_MTIME: i32 = 0x0100;
pub const ARCHIVE_MATCH_CTIME: i32 = 0x0200;
pub const ARCHIVE_MATCH_NEWER: i32 = 0x0001;
pub const ARCHIVE_MATCH_OLDER: i32 = 0x0002;
pub const ARCHIVE_MATCH_EQUAL: i32 = 0x0010;

// Options for flags bitfield
pub const OPTFLAG_AUTO_COMPRESS: u32 = 0x0000_0001;
pub const OPTFLAG_ABSOLUTE_PATHS: u32 = 0x0000_0002;
pub const OPTFLAG_CHROOT: u32 = 0x0000_0004;
pub const OPTFLAG_FAST_READ: u32 = 0x0000_0008;
pub const OPTFLAG_IGNORE_ZEROS: u32 = 0x0000_0010;
pub const OPTFLAG_INTERACTIVE: u32 = 0x0000_0020;
pub const OPTFLAG_NO_OWNER: u32 = 0x0000_0040;
pub const OPTFLAG_NO_SUBDIRS: u32 = 0x0000_0080;
pub const OPTFLAG_NULL: u32 = 0x0000_0100;
pub const OPTFLAG_NUMERIC_OWNER: u32 = 0x0000_0200;
pub const OPTFLAG_O: u32 = 0x0000_0400;
pub const OPTFLAG_STDOUT: u32 = 0x0000_0800;
pub const OPTFLAG_TOTALS: u32 = 0x0000_1000;
pub const OPTFLAG_UNLINK_FIRST: u32 = 0x0000_2000;
pub const OPTFLAG_WARN_LINKS: u32 = 0x0000_4000;
pub const OPTFLAG_NO_XATTRS: u32 = 0x0000_8000;
pub const OPTFLAG_XATTRS: u32 = 0x0001_0000;
pub const OPTFLAG_NO_ACLS: u32 = 0x0002_0000;
pub const OPTFLAG_ACLS: u32 = 0x0004_0000;
pub const OPTFLAG_NO_FFLAGS: u32 = 0x0008_0000;
pub const OPTFLAG_FFLAGS: u32 = 0x0010_0000;
pub const OPTFLAG_NO_MAC_METADATA: u32 = 0x0020_0000;
pub const OPTFLAG_MAC_METADATA: u32 = 0x0040_0000;
pub const OPTFLAG_NO_READ_SPARSE: u32 = 0x0080_0000;
pub const OPTFLAG_READ_SPARSE: u32 = 0x0100_0000;

// Fake short equivalents for long options that otherwise lack them.
// C: tar/bsdtar.h:90 (anonymous enum starting at 256)
pub const OPTION_ACLS: i32 = 256;
pub const OPTION_B64ENCODE: i32 = 257;
pub const OPTION_CHECK_LINKS: i32 = 258;
pub const OPTION_CHROOT: i32 = 259;
pub const OPTION_CLEAR_NOCHANGE_FFLAGS: i32 = 260;
pub const OPTION_EXCLUDE: i32 = 261;
pub const OPTION_EXCLUDE_VCS: i32 = 262;
pub const OPTION_FFLAGS: i32 = 263;
pub const OPTION_FORMAT: i32 = 264;
pub const OPTION_GID: i32 = 265;
pub const OPTION_GNAME: i32 = 266;
pub const OPTION_GROUP: i32 = 267;
pub const OPTION_GRZIP: i32 = 268;
pub const OPTION_HELP: i32 = 269;
pub const OPTION_HFS_COMPRESSION: i32 = 270;
pub const OPTION_IGNORE_ZEROS: i32 = 271;
pub const OPTION_INCLUDE: i32 = 272;
pub const OPTION_KEEP_NEWER_FILES: i32 = 273;
pub const OPTION_LRZIP: i32 = 274;
pub const OPTION_LZ4: i32 = 275;
pub const OPTION_LZIP: i32 = 276;
pub const OPTION_LZMA: i32 = 277;
pub const OPTION_LZOP: i32 = 278;
pub const OPTION_MAC_METADATA: i32 = 279;
pub const OPTION_NEWER_CTIME: i32 = 280;
pub const OPTION_NEWER_CTIME_THAN: i32 = 281;
pub const OPTION_NEWER_MTIME: i32 = 282;
pub const OPTION_NEWER_MTIME_THAN: i32 = 283;
pub const OPTION_NODUMP: i32 = 284;
pub const OPTION_NOPRESERVE_HFS_COMPRESSION: i32 = 285;
pub const OPTION_NO_ACLS: i32 = 286;
pub const OPTION_NO_FFLAGS: i32 = 287;
pub const OPTION_NO_MAC_METADATA: i32 = 288;
pub const OPTION_NO_READ_SPARSE: i32 = 289;
pub const OPTION_NO_SAFE_WRITES: i32 = 290;
pub const OPTION_NO_SAME_OWNER: i32 = 291;
pub const OPTION_NO_SAME_PERMISSIONS: i32 = 292;
pub const OPTION_NO_XATTRS: i32 = 293;
pub const OPTION_NULL: i32 = 294;
pub const OPTION_NUMERIC_OWNER: i32 = 295;
pub const OPTION_OLDER_CTIME: i32 = 296;
pub const OPTION_OLDER_CTIME_THAN: i32 = 297;
pub const OPTION_OLDER_MTIME: i32 = 298;
pub const OPTION_OLDER_MTIME_THAN: i32 = 299;
pub const OPTION_ONE_FILE_SYSTEM: i32 = 300;
pub const OPTION_OPTIONS: i32 = 301;
pub const OPTION_OWNER: i32 = 302;
pub const OPTION_PASSPHRASE: i32 = 303;
pub const OPTION_POSIX: i32 = 304;
pub const OPTION_READ_SPARSE: i32 = 305;
pub const OPTION_SAFE_WRITES: i32 = 306;
pub const OPTION_SAME_OWNER: i32 = 307;
pub const OPTION_STRIP_COMPONENTS: i32 = 308;
pub const OPTION_TOTALS: i32 = 309;
pub const OPTION_UID: i32 = 310;
pub const OPTION_UNAME: i32 = 311;
pub const OPTION_USE_COMPRESS_PROGRAM: i32 = 312;
pub const OPTION_UUENCODE: i32 = 313;
pub const OPTION_VERSION: i32 = 314;
pub const OPTION_XATTRS: i32 = 315;
pub const OPTION_ZSTD: i32 = 316;
pub const OPTION_MTIME: i32 = 317;
pub const OPTION_CLAMP_MTIME: i32 = 318;

/// Option-parser state (`getopt_state`).  C: tar/cmdline.c:200 (anonymous enum).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum GetoptState {
    #[default]
    Start,
    OldTar,
    NextWord,
    Short,
    Long,
}

/// `struct bsdtar`.  Strings that the C keeps as `const char *` are byte vectors (`None` = NULL).
pub struct Bsdtar {
    // Options
    /// `-f filename`; `None` is stdio (after the `"-"` mapping in `main`).
    pub filename: Option<Vec<u8>>,
    pub pending_chdir: Option<Vec<u8>>,
    pub names_from_file: Option<Vec<u8>>,
    pub bytes_per_block: i32,
    pub bytes_in_last_block: i32,
    pub verbose: i32,
    pub flags: u32,
    pub extract_flags: i32,
    pub readdisk_flags: i32,
    pub strip_components: i32,
    pub gid: i32,
    pub gname: Option<Vec<u8>>,
    pub uid: i32,
    pub uname: Option<Vec<u8>>,
    pub passphrase: Option<Vec<u8>>,
    /// Program mode: `b'c'`, `b't'`, `b'r'`, `b'u'`, `b'x'` or 0.
    pub mode: u8,
    /// `H` or `L`, per BSD conventions (0 = physical).
    pub symlink_mode: u8,
    pub option_options: Option<Vec<u8>>,
    pub day_first: bool,
    pub has_mtime: bool,
    pub clamp_mtime: bool,
    pub mtime: i64,
    pub cset: CreationSet,
    /// Option parser state, `argv`/`argc` and `argument` (see [`Getopt`]).
    pub go: Getopt,
    // If `Some`, close this when done (the -r / -u archive file).
    pub fd: Option<File>,
    // Miscellaneous state information
    pub gs_width: usize,
    pub u_width: usize,
    pub user_uid: u32,
    pub return_value: i32,
    pub warned_lead_slash: bool,
    pub next_line_is_dir: bool,
    // Data for various subsystems.
    pub diskreader: Option<ArchiveReadDisk>,
    pub resolver: Option<archive::entry::link_resolver::LinkResolver>,
    pub matching: Rc<RefCell<ArchiveMatch>>,
    pub substitution: Option<Substitution>,
}

impl Bsdtar {
    /// The C `memset(bsdtar, 0, ...)` plus the explicit initialisations at the top of `main`.
    pub fn new(argv: Vec<Vec<u8>>) -> Bsdtar {
        // C: tar/bsdtar.c:146
        Bsdtar {
            filename: None,
            pending_chdir: None,
            names_from_file: None,
            bytes_per_block: 0,
            bytes_in_last_block: 0,
            verbose: 0,
            flags: 0,
            extract_flags: 0,
            readdisk_flags: 0,
            strip_components: 0,
            gid: -1,
            gname: None,
            uid: -1,
            uname: None,
            passphrase: None,
            mode: 0,
            symlink_mode: 0,
            option_options: None,
            day_first: false,
            has_mtime: false,
            clamp_mtime: false,
            mtime: 0,
            cset: CreationSet::new(),
            go: Getopt::new(argv),
            fd: None,
            gs_width: 0,
            u_width: 0,
            user_uid: 0,
            return_value: 0,
            warned_lead_slash: false,
            next_line_is_dir: false,
            diskreader: None,
            resolver: None,
            matching: Rc::new(RefCell::new(ArchiveMatch::new())),
            substitution: None,
        }
    }

    /// `*bsdtar->argv`: the current argv word, `None` at the NULL terminator.
    pub fn cur_arg(&self) -> Option<&[u8]> {
        self.go.cur_arg()
    }
}

/// The option-parser part of `struct bsdtar` (`getopt_state`, `getopt_word`, `argv`, `argc`,
/// `argument`).  DEVIATION: split out of `Bsdtar` so the parser can be unit-tested without
/// constructing the match object.
pub struct Getopt {
    pub state: GetoptState,
    pub word: Vec<u8>,
    pub pos: usize,
    /// The whole command line; `argv_pos` is the C `argv` pointer (index of `*argv`).
    pub argv: Vec<Vec<u8>>,
    pub argv_pos: usize,
    pub argument: Option<Vec<u8>>,
}

impl Getopt {
    pub fn new(argv: Vec<Vec<u8>>) -> Getopt {
        Getopt {
            state: GetoptState::Start,
            word: Vec::new(),
            pos: 0,
            argv,
            argv_pos: 0,
            argument: None,
        }
    }

    /// `*argv`: the current argv word, `None` at the NULL terminator.
    pub fn cur_arg(&self) -> Option<&[u8]> {
        self.argv.get(self.argv_pos).map(|v| v.as_slice())
    }
}
