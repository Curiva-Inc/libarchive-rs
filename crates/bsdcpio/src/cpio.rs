//! `cpio.h`: the program state, option codes and the owner specification.
//!
//! C: cpio/cpio.h

use crate::archive_out::OutArchive;
use archive::entry::link_resolver::LinkResolver;
use libarchive_fe::api::{ArchiveMatch, ArchiveReadDisk};

/// Fixed size of the uname/gname caches (`name_cache_size`).
pub const NAME_CACHE_SIZE: usize = 101;

/// `struct name_cache`.
#[derive(Clone)]
pub struct NameCache {
    pub probes: i32,
    pub hits: i32,
    pub size: usize,
    pub cache: Vec<(u32, Option<Vec<u8>>)>,
}

/// `struct cpio`.
// C: cpio/cpio.h:34
pub struct Cpio {
    /// Option parsing.
    pub argument: Option<Vec<u8>>,

    // Options
    pub add_filter: i32,
    pub filename: Option<Vec<u8>>,
    /// `-i -o -p`, 0 when unset.
    pub mode: i32,
    pub compress: i32,
    pub format: Option<Vec<u8>>,
    pub bytes_per_block: i32,
    pub verbose: i32,
    pub dot: i32,
    pub quiet: i32,
    pub extract_flags: i32,
    pub option_append: i32,
    pub option_atime_restore: i32,
    pub option_follow_links: i32,
    pub option_link: i32,
    pub option_list: i32,
    pub option_null: bool,
    pub option_numeric_uid_gid: i32,
    pub option_pwb: i32,
    pub option_rename: i32,
    pub destdir: Option<Vec<u8>>,
    pub uid_override: i32,
    pub uname_override: Option<Vec<u8>>,
    pub gid_override: i32,
    pub gname_override: Option<Vec<u8>>,
    /// True if the locale prefers day/month (never set by the C either).
    pub day_first: i32,
    pub passphrase: Option<Vec<u8>>,

    // Miscellaneous state information
    pub archive: Option<OutArchive>,
    pub archive_read_disk: Option<ArchiveReadDisk>,
    /// Remaining command line words (`argv` after the part already consumed).
    pub argv: Vec<Vec<u8>>,
    pub argv_pos: usize,
    /// `cpio_getopt` statics.
    pub getopt_state: GetoptState,
    pub opt_word: Vec<u8>,
    pub opt_off: usize,
    /// Value returned by main().
    pub return_value: i32,
    pub linkresolver: Option<LinkResolver>,

    pub uname_cache: Option<NameCache>,
    pub gname_cache: Option<NameCache>,

    // Work data.
    pub matching: Option<ArchiveMatch>,
    pub buff: Vec<u8>,
}

/// `state_start, state_next_word, state_short, state_long` of `cpio_getopt`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GetoptState {
    Start,
    NextWord,
    Short,
    Long,
}

impl Cpio {
    /// `memset(cpio, 0, sizeof(*cpio))` plus the `buff` assignment.
    pub fn new(argv: Vec<Vec<u8>>) -> Cpio {
        Cpio {
            argument: None,
            add_filter: 0,
            filename: None,
            mode: 0,
            compress: 0,
            format: None,
            bytes_per_block: 0,
            verbose: 0,
            dot: 0,
            quiet: 0,
            extract_flags: 0,
            option_append: 0,
            option_atime_restore: 0,
            option_follow_links: 0,
            option_link: 0,
            option_list: 0,
            option_null: false,
            option_numeric_uid_gid: 0,
            option_pwb: 0,
            option_rename: 0,
            destdir: None,
            uid_override: 0,
            uname_override: None,
            gid_override: 0,
            gname_override: None,
            day_first: 0,
            passphrase: None,
            archive: None,
            archive_read_disk: None,
            argv,
            argv_pos: 0,
            getopt_state: GetoptState::Start,
            opt_word: Vec::new(),
            opt_off: 0,
            return_value: 0,
            linkresolver: None,
            uname_cache: None,
            gname_cache: None,
            matching: None,
            buff: vec![0u8; 16384],
        }
    }
}

/// `struct cpio_owner`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CpioOwner {
    pub uid: i32,
    pub gid: i32,
    pub uname: Option<Vec<u8>>,
    pub gname: Option<Vec<u8>>,
}

/// Fake short equivalents for long options that otherwise lack them.
pub const OPTION_B64ENCODE: i32 = 1;
pub const OPTION_GRZIP: i32 = 2;
pub const OPTION_INSECURE: i32 = 3;
pub const OPTION_LRZIP: i32 = 4;
pub const OPTION_LZ4: i32 = 5;
pub const OPTION_LZMA: i32 = 6;
pub const OPTION_LZOP: i32 = 7;
pub const OPTION_PASSPHRASE: i32 = 8;
pub const OPTION_NO_PRESERVE_OWNER: i32 = 9;
pub const OPTION_PRESERVE_OWNER: i32 = 10;
pub const OPTION_QUIET: i32 = 11;
pub const OPTION_UUENCODE: i32 = 12;
pub const OPTION_VERSION: i32 = 13;
pub const OPTION_ZSTD: i32 = 14;
