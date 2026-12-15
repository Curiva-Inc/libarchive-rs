//! bsdtar: Rust port of libarchive's `tar/bsdtar.c`.
//!
//! C: tar/bsdtar.c

mod bsdtar;
mod cmdline;
mod creation_set;
mod read;
mod subst;
mod sys;
mod util;
mod write;

use archive::util::*;
use bsdtar::*;
use libarchive_fe::err::{exit, getprogname, setprogname};
use libarchive_fe::{lafe_errc, lafe_warnc};
use std::os::unix::ffi::OsStrExt;
use util::*;

// A basic set of security flags to request from libarchive.
// C: tar/bsdtar.c:84
const SECURITY: i32 = ARCHIVE_EXTRACT_SECURE_SYMLINKS | ARCHIVE_EXTRACT_SECURE_NODOTDOT;

// C: tar/bsdtar.c:91
static VCS_FILES: &[&str] = &[
    /* CVS */
    "CVS",
    ".cvsignore",
    /* RCS */
    "RCS",
    /* SCCS */
    "SCCS",
    /* SVN */
    ".svn",
    /* git */
    ".git",
    ".gitignore",
    ".gitattributes",
    ".gitmodules",
    /* Arch */
    ".arch-ids",
    "{arch}",
    "=RELEASE-ID",
    "=meta-update",
    "=update",
    /* Bazaar */
    ".bzr",
    ".bzrignore",
    ".bzrtags",
    /* Mercurial */
    ".hg",
    ".hgignore",
    ".hgtags",
    /* darcs */
    "_darcs",
];

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// `strtol` + the validity test shared by the numeric options: `Some(v)` when the whole
/// string is a number.
fn parse_whole(arg: &[u8]) -> Option<i64> {
    let (v, n) = strtol10(arg);
    if arg.is_empty() || n != arg.len() {
        None
    } else {
        Some(v)
    }
}

fn main() {
    let argv: Vec<Vec<u8>> = std::env::args_os().map(|a| a.as_bytes().to_vec()).collect();
    exit(real_main(argv));
}

// C: tar/bsdtar.c:134
fn real_main(argv: Vec<Vec<u8>>) -> i32 {
    let mut compression: i32 = 0;
    let mut compression2: i32 = 0;
    let mut compression_name: &str = "";
    let mut compression2_name: &str = "";
    let mut compress_program: Option<Vec<u8>> = None;
    let now = sys::now();

    let prog0 = argv.first().map(|a| lossy(a));
    // Set up signal handling.
    if let Err((name, e)) = sys::setup_signals() {
        // Set lafe_progname before calling lafe_warnc.
        setprogname(prog0.as_deref(), "bsdtar");
        lafe_errc!(1, e, "sigaction({}) failed", name);
    }

    // Set lafe_progname before calling lafe_warnc.
    setprogname(prog0.as_deref(), "bsdtar");

    if !sys::setlocale_all() {
        lafe_warnc!(0, "Failed to set default locale");
    }
    let mut possible_help_request = false;

    let mut bsdtar = Bsdtar::new(argv);
    // (HAVE_D_MD_ORDER is not defined on Linux: day_first stays false.)

    // Look up uid of current user for future reference
    bsdtar.user_uid = sys::geteuid();

    // Default: open tape drive.
    bsdtar.filename = std::env::var_os("TAPE").map(|t| t.as_bytes().to_vec());
    if bsdtar.filename.is_none() && std::fs::metadata("/dev/st0").is_ok() {
        bsdtar.filename = Some(b"/dev/st0".to_vec());
    }
    if bsdtar.filename.is_none() {
        bsdtar.filename = Some(b"-".to_vec());
    }

    // Default block size settings.
    bsdtar.bytes_per_block = DEFAULT_BYTES_PER_BLOCK;
    // Allow library to default this unless user specifies -b.
    bsdtar.bytes_in_last_block = -1;

    // Default: preserve mod time on extract
    bsdtar.extract_flags = ARCHIVE_EXTRACT_TIME;

    // Default: Perform basic security checks.
    bsdtar.extract_flags |= SECURITY;

    // On POSIX systems, assume --same-owner and -p when run by the root user.
    if bsdtar.user_uid == 0 {
        bsdtar.extract_flags |= ARCHIVE_EXTRACT_OWNER;
        bsdtar.extract_flags |= ARCHIVE_EXTRACT_PERM;
        bsdtar.extract_flags |= ARCHIVE_EXTRACT_ACL;
        bsdtar.extract_flags |= ARCHIVE_EXTRACT_XATTR;
        bsdtar.extract_flags |= ARCHIVE_EXTRACT_FFLAGS;
        bsdtar.extract_flags |= ARCHIVE_EXTRACT_MAC_METADATA;
    }

    // Enable Mac OS "copyfile()" extension by default.  This has no effect on other platforms.
    bsdtar.readdisk_flags |= ARCHIVE_READDISK_MAC_COPYFILE;

    // Comments following each option indicate where that option originated: SUSv2, POSIX, GNU
    // tar, star, etc.
    loop {
        let opt = bsdtar.getopt();
        if opt == -1 {
            break;
        }
        let arg: Vec<u8> = bsdtar.go.argument.clone().unwrap_or_default();
        let optc = |c: u8| opt == c as i32;
        if optc(b'a') {
            bsdtar.flags |= OPTFLAG_AUTO_COMPRESS;
        } else if opt == OPTION_ACLS {
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_ACL;
            bsdtar.readdisk_flags &= !ARCHIVE_READDISK_NO_ACL;
            bsdtar.flags |= OPTFLAG_ACLS;
        } else if optc(b'B') {
            // libarchive doesn't need this; just ignore it.
        } else if optc(b'b') {
            match parse_whole(&arg) {
                Some(l) if l > 0 && l <= 8192 => {
                    bsdtar.bytes_per_block = 512 * l as i32;
                    // Explicit -b forces last block size.
                    bsdtar.bytes_in_last_block = bsdtar.bytes_per_block;
                }
                _ => lafe_errc!(1, 0, "Invalid or out of range (1..8192) argument to -b"),
            }
        } else if opt == OPTION_B64ENCODE {
            if compression2 != 0 {
                lafe_errc!(1, 0, "Can't specify both --uuencode and --b64encode");
            }
            compression2 = opt;
            compression2_name = "b64encode";
        } else if optc(b'C') {
            if arg.is_empty() {
                lafe_errc!(1, 0, "Meaningless option: -C ''");
            }
            bsdtar.set_chdir(&arg);
        } else if optc(b'c') {
            set_mode(&mut bsdtar, opt);
        } else if opt == OPTION_CHECK_LINKS {
            bsdtar.flags |= OPTFLAG_WARN_LINKS;
        } else if opt == OPTION_CHROOT {
            bsdtar.flags |= OPTFLAG_CHROOT;
        } else if opt == OPTION_CLEAR_NOCHANGE_FFLAGS {
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_CLEAR_NOCHANGE_FFLAGS;
        } else if opt == OPTION_EXCLUDE {
            if bsdtar.matching.borrow_mut().exclude_pattern(&lossy(&arg)) != archive::Status::Ok {
                lafe_errc!(1, 0, "Couldn't exclude {}", lossy(&arg));
            }
        } else if opt == OPTION_EXCLUDE_VCS {
            for v in VCS_FILES {
                if bsdtar.matching.borrow_mut().exclude_pattern(v) != archive::Status::Ok {
                    lafe_errc!(1, 0, "Couldn't exclude {}", v);
                }
            }
        } else if opt == OPTION_FFLAGS {
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_FFLAGS;
            bsdtar.readdisk_flags &= !ARCHIVE_READDISK_NO_FFLAGS;
            bsdtar.flags |= OPTFLAG_FFLAGS;
        } else if opt == OPTION_FORMAT {
            bsdtar.cset.set_format(&arg);
        } else if optc(b'f') {
            bsdtar.filename = Some(arg);
        } else if opt == OPTION_GID {
            match parse_whole(&arg) {
                Some(l) if l >= 0 && l < i32::MAX as i64 => bsdtar.gid = l as i32,
                _ => lafe_errc!(1, 0, "Invalid argument to --gid"),
            }
        } else if opt == OPTION_GNAME {
            bsdtar.gname = Some(arg);
        } else if opt == OPTION_GROUP {
            if let Some(c) = arg.iter().position(|&b| b == b':') {
                if c + 1 == arg.len() {
                    lafe_errc!(1, 0, "Invalid argument to --group (missing id after :)");
                }
                let (name, num) = (&arg[..c], &arg[c + 1..]);
                match parse_whole(num) {
                    Some(l) if l >= 0 && l < i32::MAX as i64 => bsdtar.gid = l as i32,
                    _ => lafe_errc!(
                        1,
                        0,
                        "Invalid argument to --group ({} is not a number)",
                        lossy(num)
                    ),
                }
                bsdtar.gname = Some(name.to_vec());
            } else {
                match parse_whole(&arg) {
                    Some(l) if l >= 0 && l < i32::MAX as i64 => {
                        bsdtar.gid = l as i32;
                        bsdtar.gname = Some(Vec::new());
                    }
                    _ => bsdtar.gname = Some(arg),
                }
            }
        } else if opt == OPTION_GRZIP {
            set_compression(&mut compression, &mut compression_name, opt, "grzip");
        } else if optc(b'H') {
            bsdtar.symlink_mode = b'H';
        } else if optc(b'h') {
            bsdtar.symlink_mode = b'L';
            // Hack: -h by itself is the "help" command.
            possible_help_request = true;
        } else if opt == OPTION_HELP {
            long_help();
        } else if opt == OPTION_HFS_COMPRESSION {
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_HFS_COMPRESSION_FORCED;
        } else if opt == OPTION_IGNORE_ZEROS {
            bsdtar.flags |= OPTFLAG_IGNORE_ZEROS;
        } else if optc(b'I') {
            bsdtar.names_from_file = Some(arg);
        } else if opt == OPTION_INCLUDE {
            // No one else has the @archive extension, so no one else needs this to filter
            // entries when transforming archives.
            if bsdtar.matching.borrow_mut().include_pattern(&lossy(&arg)) != archive::Status::Ok {
                lafe_errc!(1, 0, "Failed to add {} to inclusion list", lossy(&arg));
            }
        } else if optc(b'j') {
            set_compression(&mut compression, &mut compression_name, opt, "bzip2");
        } else if optc(b'J') {
            set_compression(&mut compression, &mut compression_name, opt, "xz");
        } else if optc(b'k') {
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_NO_OVERWRITE;
        } else if opt == OPTION_KEEP_NEWER_FILES {
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_NO_OVERWRITE_NEWER;
        } else if optc(b'L') {
            bsdtar.symlink_mode = b'L';
        } else if optc(b'l') {
            bsdtar.flags |= OPTFLAG_WARN_LINKS;
        } else if opt == OPTION_LRZIP
            || opt == OPTION_LZ4
            || opt == OPTION_LZIP
            || opt == OPTION_LZMA
            || opt == OPTION_LZOP
            || opt == OPTION_ZSTD
        {
            let n = match opt {
                OPTION_LRZIP => "lrzip",
                OPTION_LZ4 => "lz4",
                OPTION_LZIP => "lzip",
                OPTION_LZMA => "lzma",
                OPTION_LZOP => "lzop",
                _ => "zstd",
            };
            set_compression(&mut compression, &mut compression_name, opt, n);
        } else if optc(b'm') {
            bsdtar.extract_flags &= !ARCHIVE_EXTRACT_TIME;
        } else if opt == OPTION_MAC_METADATA {
            bsdtar.readdisk_flags |= ARCHIVE_READDISK_MAC_COPYFILE;
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_MAC_METADATA;
            bsdtar.flags |= OPTFLAG_MAC_METADATA;
        } else if optc(b'n') {
            bsdtar.flags |= OPTFLAG_NO_SUBDIRS;
        }
        // Selecting files by time:
        //    --newer-?time='date' Only files newer than 'date'
        //    --newer-?time-than='file' Only files newer than time on specified file
        else if opt == OPTION_NEWER_CTIME {
            include_date(&bsdtar, ARCHIVE_MATCH_CTIME | ARCHIVE_MATCH_NEWER, &arg);
        } else if opt == OPTION_NEWER_CTIME_THAN {
            include_file_time(&bsdtar, ARCHIVE_MATCH_CTIME | ARCHIVE_MATCH_NEWER, &arg);
        } else if opt == OPTION_NEWER_MTIME {
            include_date(&bsdtar, ARCHIVE_MATCH_MTIME | ARCHIVE_MATCH_NEWER, &arg);
        } else if opt == OPTION_NEWER_MTIME_THAN {
            include_file_time(&bsdtar, ARCHIVE_MATCH_MTIME | ARCHIVE_MATCH_NEWER, &arg);
        } else if opt == OPTION_NODUMP {
            bsdtar.readdisk_flags |= ARCHIVE_READDISK_HONOR_NODUMP;
        } else if opt == OPTION_NOPRESERVE_HFS_COMPRESSION {
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_NO_HFS_COMPRESSION;
        } else if opt == OPTION_NO_ACLS {
            bsdtar.extract_flags &= !ARCHIVE_EXTRACT_ACL;
            bsdtar.readdisk_flags |= ARCHIVE_READDISK_NO_ACL;
            bsdtar.flags |= OPTFLAG_NO_ACLS;
        } else if opt == OPTION_NO_FFLAGS {
            bsdtar.extract_flags &= !ARCHIVE_EXTRACT_FFLAGS;
            bsdtar.readdisk_flags |= ARCHIVE_READDISK_NO_FFLAGS;
            bsdtar.flags |= OPTFLAG_NO_FFLAGS;
        } else if opt == OPTION_NO_MAC_METADATA {
            bsdtar.readdisk_flags &= !ARCHIVE_READDISK_MAC_COPYFILE;
            bsdtar.extract_flags &= !ARCHIVE_EXTRACT_MAC_METADATA;
            bsdtar.flags |= OPTFLAG_NO_MAC_METADATA;
        } else if opt == OPTION_NO_READ_SPARSE {
            bsdtar.readdisk_flags |= ARCHIVE_READDISK_NO_SPARSE;
            bsdtar.flags |= OPTFLAG_NO_READ_SPARSE;
        } else if opt == OPTION_NO_SAFE_WRITES {
            bsdtar.extract_flags &= !ARCHIVE_EXTRACT_SAFE_WRITES;
        } else if opt == OPTION_NO_SAME_OWNER {
            bsdtar.extract_flags &= !ARCHIVE_EXTRACT_OWNER;
        } else if opt == OPTION_NO_SAME_PERMISSIONS {
            bsdtar.extract_flags &= !ARCHIVE_EXTRACT_PERM;
            bsdtar.extract_flags &= !ARCHIVE_EXTRACT_ACL;
            bsdtar.extract_flags &= !ARCHIVE_EXTRACT_XATTR;
            bsdtar.extract_flags &= !ARCHIVE_EXTRACT_FFLAGS;
            bsdtar.extract_flags &= !ARCHIVE_EXTRACT_MAC_METADATA;
        } else if opt == OPTION_NO_XATTRS {
            bsdtar.extract_flags &= !ARCHIVE_EXTRACT_XATTR;
            bsdtar.readdisk_flags |= ARCHIVE_READDISK_NO_XATTR;
            bsdtar.flags |= OPTFLAG_NO_XATTRS;
        } else if opt == OPTION_NULL {
            bsdtar.flags |= OPTFLAG_NULL;
        } else if opt == OPTION_NUMERIC_OWNER {
            bsdtar.uname = Some(Vec::new());
            bsdtar.gname = Some(Vec::new());
            bsdtar.flags |= OPTFLAG_NUMERIC_OWNER;
        } else if optc(b'O') {
            bsdtar.flags |= OPTFLAG_STDOUT;
        } else if optc(b'o') {
            bsdtar.flags |= OPTFLAG_O;
        }
        // Selecting files by time:
        //    --older-?time='date' Only files older than 'date'
        //    --older-?time-than='file' Only files older than time on specified file
        else if opt == OPTION_OLDER_CTIME {
            include_date(&bsdtar, ARCHIVE_MATCH_CTIME | ARCHIVE_MATCH_OLDER, &arg);
        } else if opt == OPTION_OLDER_CTIME_THAN {
            include_file_time(&bsdtar, ARCHIVE_MATCH_CTIME | ARCHIVE_MATCH_OLDER, &arg);
        } else if opt == OPTION_OLDER_MTIME {
            include_date(&bsdtar, ARCHIVE_MATCH_MTIME | ARCHIVE_MATCH_OLDER, &arg);
        } else if opt == OPTION_OLDER_MTIME_THAN {
            include_file_time(&bsdtar, ARCHIVE_MATCH_MTIME | ARCHIVE_MATCH_OLDER, &arg);
        } else if opt == OPTION_ONE_FILE_SYSTEM {
            bsdtar.readdisk_flags |= ARCHIVE_READDISK_NO_TRAVERSE_MOUNTS;
        } else if opt == OPTION_OPTIONS {
            if let Some(prev) = &bsdtar.option_options {
                lafe_warnc!(
                    0,
                    "Ignoring previous option '{}', separate multiple options with commas",
                    lossy(prev)
                );
            }
            bsdtar.option_options = Some(arg);
        } else if opt == OPTION_OWNER {
            if let Some(c) = arg.iter().position(|&b| b == b':') {
                if c + 1 == arg.len() {
                    lafe_errc!(1, 0, "Invalid argument to --owner (missing id after :)");
                }
                let (name, num) = (&arg[..c], &arg[c + 1..]);
                match parse_whole(num) {
                    Some(l) if l >= 0 && l < i32::MAX as i64 => bsdtar.uid = l as i32,
                    _ => lafe_errc!(
                        1,
                        0,
                        "Invalid argument to --owner ({} is not a number)",
                        lossy(num)
                    ),
                }
                bsdtar.uname = Some(name.to_vec());
            } else {
                match parse_whole(&arg) {
                    Some(l) if l >= 0 && l < i32::MAX as i64 => {
                        bsdtar.uid = l as i32;
                        bsdtar.uname = Some(Vec::new());
                    }
                    _ => bsdtar.uname = Some(arg),
                }
            }
        } else if opt == OPTION_MTIME {
            bsdtar.has_mtime = true;
            bsdtar.mtime = archive::getdate::archive_parse_date(now, &arg);
            if bsdtar.mtime == -1 {
                lafe_errc!(1, 0, "Invalid argument to --mtime (bad date string)");
            }
        } else if opt == OPTION_CLAMP_MTIME {
            bsdtar.clamp_mtime = true;
        } else if optc(b'P') {
            bsdtar.extract_flags &= !SECURITY;
            bsdtar.flags |= OPTFLAG_ABSOLUTE_PATHS;
        } else if optc(b'p') {
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_PERM;
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_ACL;
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_XATTR;
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_FFLAGS;
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_MAC_METADATA;
        } else if opt == OPTION_PASSPHRASE {
            bsdtar.passphrase = Some(arg);
        } else if opt == OPTION_POSIX {
            bsdtar.cset.set_format(b"pax");
        } else if optc(b'q') {
            bsdtar.flags |= OPTFLAG_FAST_READ;
        } else if optc(b'r') {
            set_mode(&mut bsdtar, opt);
        } else if opt == OPTION_READ_SPARSE {
            bsdtar.readdisk_flags &= !ARCHIVE_READDISK_NO_SPARSE;
            bsdtar.flags |= OPTFLAG_READ_SPARSE;
        } else if optc(b'S') {
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_SPARSE;
        } else if optc(b's') {
            subst::add_substitution(&mut bsdtar.substitution, &arg);
        } else if opt == OPTION_SAFE_WRITES {
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_SAFE_WRITES;
        } else if opt == OPTION_SAME_OWNER {
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_OWNER;
        } else if opt == OPTION_STRIP_COMPONENTS {
            match parse_whole(&arg) {
                Some(l) if (0..=100000).contains(&l) => bsdtar.strip_components = l as i32,
                _ => lafe_errc!(1, 0, "Invalid argument to --strip-components"),
            }
        } else if optc(b'T') {
            if bsdtar.names_from_file.is_some() {
                lafe_errc!(1, 0, "Multiple --files-from/-T options are not supported");
            }
            bsdtar.names_from_file = Some(arg);
        } else if optc(b't') {
            set_mode(&mut bsdtar, opt);
            bsdtar.verbose += 1;
        } else if opt == OPTION_TOTALS {
            bsdtar.flags |= OPTFLAG_TOTALS;
        } else if optc(b'U') {
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_UNLINK;
            bsdtar.flags |= OPTFLAG_UNLINK_FIRST;
        } else if optc(b'u') {
            set_mode(&mut bsdtar, opt);
        } else if opt == OPTION_UID {
            match parse_whole(&arg) {
                Some(l) if l >= 0 && l < i32::MAX as i64 => bsdtar.uid = l as i32,
                _ => lafe_errc!(1, 0, "Invalid argument to --uid"),
            }
        } else if opt == OPTION_UNAME {
            bsdtar.uname = Some(arg);
        } else if opt == OPTION_UUENCODE {
            if compression2 != 0 {
                lafe_errc!(1, 0, "Can't specify both --uuencode and --b64encode");
            }
            compression2 = opt;
            compression2_name = "uuencode";
        } else if optc(b'v') {
            bsdtar.verbose += 1;
        } else if opt == OPTION_VERSION {
            version();
        } else if optc(b'w') {
            bsdtar.flags |= OPTFLAG_INTERACTIVE;
        } else if optc(b'X') {
            if bsdtar
                .matching
                .borrow_mut()
                .exclude_pattern_from_file(&lossy(&arg), false)
                != archive::Status::Ok
            {
                let es = bsdtar.matching.borrow().error_string();
                lafe_errc!(1, 0, "Error : {}", or_null(es.as_deref()));
            }
        } else if optc(b'x') {
            set_mode(&mut bsdtar, opt);
        } else if opt == OPTION_XATTRS {
            bsdtar.extract_flags |= ARCHIVE_EXTRACT_XATTR;
            bsdtar.readdisk_flags &= !ARCHIVE_READDISK_NO_XATTR;
            bsdtar.flags |= OPTFLAG_XATTRS;
        } else if optc(b'y') {
            set_compression(&mut compression, &mut compression_name, opt, "bzip2");
        } else if optc(b'Z') {
            set_compression(&mut compression, &mut compression_name, opt, "compress");
        } else if optc(b'z') {
            set_compression(&mut compression, &mut compression_name, opt, "gzip");
        } else if opt == OPTION_USE_COMPRESS_PROGRAM {
            compress_program = Some(arg);
        } else {
            usage();
        }
    }

    // Sanity-check options.

    // If no "real" mode was specified, treat -h as --help.
    if bsdtar.mode == 0 && possible_help_request {
        long_help();
    }

    // Otherwise, a mode is required.
    if bsdtar.mode == 0 {
        lafe_errc!(1, 0, "Must specify one of -c, -r, -t, -u, -x");
    }

    // Check boolean options only permitted in certain modes.
    if bsdtar.flags & OPTFLAG_AUTO_COMPRESS != 0 {
        only_mode(&bsdtar, "-a", "cx");
        if bsdtar.mode == b'x' {
            bsdtar.flags &= !OPTFLAG_AUTO_COMPRESS;
            lafe_warnc!(0, "Ignoring option -a in mode -x");
        }
    }
    if bsdtar.readdisk_flags & ARCHIVE_READDISK_NO_TRAVERSE_MOUNTS != 0 {
        only_mode(&bsdtar, "--one-file-system", "cru");
    }
    if bsdtar.flags & OPTFLAG_FAST_READ != 0 {
        only_mode(&bsdtar, "--fast-read", "xt");
    }
    if bsdtar.extract_flags & ARCHIVE_EXTRACT_HFS_COMPRESSION_FORCED != 0 {
        only_mode(&bsdtar, "--hfsCompression", "x");
    }
    if bsdtar.extract_flags & ARCHIVE_EXTRACT_NO_HFS_COMPRESSION != 0 {
        only_mode(&bsdtar, "--nopreserveHFSCompression", "x");
    }
    if bsdtar.readdisk_flags & ARCHIVE_READDISK_HONOR_NODUMP != 0 {
        only_mode(&bsdtar, "--nodump", "cru");
    }
    if bsdtar.flags & OPTFLAG_ACLS != 0 {
        only_mode(&bsdtar, "--acls", "crux");
    }
    if bsdtar.flags & OPTFLAG_NO_ACLS != 0 {
        only_mode(&bsdtar, "--no-acls", "crux");
    }
    if bsdtar.flags & OPTFLAG_XATTRS != 0 {
        only_mode(&bsdtar, "--xattrs", "crux");
    }
    if bsdtar.flags & OPTFLAG_NO_XATTRS != 0 {
        only_mode(&bsdtar, "--no-xattrs", "crux");
    }
    if bsdtar.flags & OPTFLAG_FFLAGS != 0 {
        only_mode(&bsdtar, "--fflags", "crux");
    }
    if bsdtar.flags & OPTFLAG_NO_FFLAGS != 0 {
        only_mode(&bsdtar, "--no-fflags", "crux");
    }
    if bsdtar.flags & OPTFLAG_MAC_METADATA != 0 {
        only_mode(&bsdtar, "--mac-metadata", "crux");
    }
    if bsdtar.flags & OPTFLAG_NO_MAC_METADATA != 0 {
        only_mode(&bsdtar, "--no-mac-metadata", "crux");
    }
    if bsdtar.flags & OPTFLAG_O != 0 {
        match bsdtar.mode {
            b'c' => {
                // In GNU tar, -o means "old format."  The "ustar" format is the closest thing
                // supported by libarchive.
                bsdtar.cset.set_format(b"ustar");
            }
            b'x' => {
                // POSIX-compatible behavior.
                bsdtar.flags |= OPTFLAG_NO_OWNER;
                bsdtar.extract_flags &= !ARCHIVE_EXTRACT_OWNER;
            }
            _ => only_mode(&bsdtar, "-o", "xc"),
        }
    }
    if bsdtar.flags & OPTFLAG_STDOUT != 0 {
        only_mode(&bsdtar, "-O", "xt");
    }
    if bsdtar.flags & OPTFLAG_UNLINK_FIRST != 0 {
        only_mode(&bsdtar, "-U", "x");
    }
    if bsdtar.flags & OPTFLAG_WARN_LINKS != 0 {
        only_mode(&bsdtar, "--check-links", "cr");
    }

    if bsdtar.flags & OPTFLAG_AUTO_COMPRESS != 0 && {
        let f = bsdtar.filename.clone().unwrap_or_default();
        bsdtar.cset.auto_compress(&f)
    } {
        // Ignore specified compressions if auto-compress works.
        compression = 0;
        compression2 = 0;
    }
    // Check other parameters only permitted in certain modes.
    if let Some(cp) = &compress_program {
        only_mode(&bsdtar, "--use-compress-program", "cxt");
        bsdtar.cset.add_filter_program(cp);
        // Ignore specified compressions.
        compression = 0;
        compression2 = 0;
    }
    if compression != 0 {
        let buff = match compression as u8 {
            b'J' | b'j' | b'y' | b'Z' | b'z' if compression < 256 => {
                format!("-{}", compression as u8 as char)
            }
            _ => format!("--{}", compression_name),
        };
        only_mode(&bsdtar, &buff, "cxt");
        bsdtar.cset.add_filter(compression_name.as_bytes());
    }
    if compression2 != 0 {
        let buff = format!("--{}", compression2_name);
        only_mode(&bsdtar, &buff, "cxt");
        bsdtar.cset.add_filter(compression2_name.as_bytes());
    }
    if bsdtar.cset.get_format().is_some() {
        only_mode(&bsdtar, "--format", "cru");
    }
    if bsdtar.symlink_mode != 0 {
        let buff = format!("-{}", bsdtar.symlink_mode as char);
        only_mode(&bsdtar, &buff, "cru");
    }

    if !bsdtar.has_mtime && bsdtar.clamp_mtime {
        lafe_errc!(1, 0, "--clamp-mtime is not valid without --mtime <date>");
    }

    // When creating an archive from a directory tree, the directory walking code will already
    // avoid entering directories when recursive inclusion of directory content is disabled,
    // therefore changing the matching behavior has no effect for creation modes.  It is
    // relevant for extraction or listing.
    bsdtar
        .matching
        .borrow_mut()
        .set_inclusion_recursion(bsdtar.flags & OPTFLAG_NO_SUBDIRS == 0);

    // Filename "-" implies stdio.
    if bsdtar.filename.as_deref() == Some(b"-") {
        bsdtar.filename = None;
    }

    match bsdtar.mode {
        b'c' => bsdtar.tar_mode_c(),
        b'r' => bsdtar.tar_mode_r(),
        b't' => bsdtar.tar_mode_t(),
        b'u' => bsdtar.tar_mode_u(),
        b'x' => bsdtar.tar_mode_x(),
        _ => {}
    }

    subst::cleanup_substitution(&mut bsdtar.substitution);

    if bsdtar.return_value != 0 {
        lafe_warnc!(0, "Error exit delayed from previous errors.");
    }
    bsdtar.return_value
}

/// The repeated `compression` bookkeeping of the C `switch`.
fn set_compression(
    compression: &mut i32,
    name: &mut &'static str,
    opt: i32,
    new_name: &'static str,
) {
    if *compression != 0 {
        let cur = *compression;
        let show = |c: i32| -> String {
            if c < 256 {
                (c as u8 as char).to_string()
            } else {
                // `%c` of an int > 255 prints its low byte.
                ((c & 0xff) as u8 as char).to_string()
            }
        };
        lafe_errc!(1, 0, "Can't specify both -{} and -{}", show(opt), show(cur));
    }
    *compression = opt;
    *name = new_name;
}

fn include_date(bsdtar: &Bsdtar, flag: i32, arg: &[u8]) {
    if bsdtar.matching.borrow_mut().include_date(flag, &lossy(arg)) != archive::Status::Ok {
        let es = bsdtar.matching.borrow().error_string();
        lafe_errc!(1, 0, "Error : {}", or_null(es.as_deref()));
    }
}

fn include_file_time(bsdtar: &Bsdtar, flag: i32, arg: &[u8]) {
    if bsdtar
        .matching
        .borrow_mut()
        .include_file_time(flag, &lossy(arg))
        != archive::Status::Ok
    {
        let es = bsdtar.matching.borrow().error_string();
        lafe_errc!(1, 0, "Error : {}", or_null(es.as_deref()));
    }
}

// C: tar/bsdtar.c:758
fn set_mode(bsdtar: &mut Bsdtar, opt: i32) {
    if bsdtar.mode != 0 && bsdtar.mode as i32 != opt {
        lafe_errc!(
            1,
            0,
            "Can't specify both -{} and -{}",
            opt as u8 as char,
            bsdtar.mode as char
        );
    }
    bsdtar.mode = opt as u8;
}

/// Verify that the mode is correct.
// C: tar/bsdtar.c:770
fn only_mode(bsdtar: &Bsdtar, opt: &str, valid_modes: &str) {
    if !valid_modes.as_bytes().contains(&bsdtar.mode) {
        lafe_errc!(
            1,
            0,
            "Option {} is not permitted in mode -{}",
            opt,
            bsdtar.mode as char
        );
    }
}

// C: tar/bsdtar.c:781
pub fn usage() -> ! {
    let p = getprogname();
    let s = format!(
        "Usage:\n  List:    {p} -tf <archive-filename>\n  Extract: {p} -xf <archive-filename>\n  Create:  {p} -cf <archive-filename> [filenames...]\n  Help:    {p} --help\n"
    );
    out_write(Stream::Stderr, s.as_bytes());
    exit(1);
}

// C: tar/bsdtar.c:798
fn version() -> ! {
    let s = format!(
        "bsdtar {} - {} \n",
        BSDTAR_VERSION_STRING,
        archive_version_details()
    );
    out_write(Stream::Stdout, s.as_bytes());
    exit(0);
}

// C: tar/bsdtar.c:807
static LONG_HELP_MSG: &str = "First option must be a mode specifier:\n\
  -c Create  -r Add/Replace  -t List  -u Update  -x Extract\n\
Common Options:\n\
  -b #  Use # 512-byte records per I/O block\n\
  -f <filename>  Location of archive (default /dev/st0)\n\
  -v    Verbose\n\
  -w    Interactive\n\
Create: %p -c [options] [<file> | <dir> | @<archive> | -C <dir> ]\n\
  <file>, <dir>  add these items to archive\n\
  -z, -j, -J, --lzma  Compress archive with gzip/bzip2/xz/lzma\n\
  --format {ustar|pax|cpio|shar}  Select archive format\n\
  --exclude <pattern>  Skip files that match pattern\n\
  --mtime <date>  Set modification times for added files\n\
  --clamp-mtime   Only set modification times for files newer than --mtime\n\
  -C <dir>  Change to <dir> before processing remaining files\n\
  @<archive>  Add entries from <archive> to output\n\
List: %p -t [options] [<patterns>]\n\
  <patterns>  If specified, list only entries that match\n\
Extract: %p -x [options] [<patterns>]\n\
  <patterns>  If specified, extract only entries that match\n\
  -k    Keep (don't overwrite) existing files\n\
  -m    Don't restore modification times\n\
  -O    Write entries to stdout, don't restore to disk\n\
  -p    Restore permissions (including ACLs, owner, file flags)\n";

// Note that the word 'bsdtar' will always appear in the first line of output.
// C: tar/bsdtar.c:849
fn long_help() -> ! {
    let prog = getprogname();

    out_flush(Stream::Stderr);

    let p = if prog != "bsdtar" { "(bsdtar)" } else { "" };
    let mut s = format!("{}{}: manipulate archive files\n", prog, p);
    s.push_str(&LONG_HELP_MSG.replace("%p", &prog));
    out_write(Stream::Stdout, s.as_bytes());
    version();
}
