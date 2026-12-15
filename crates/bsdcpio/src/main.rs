//! bsdcpio: the libarchive `cpio` tool.
//!
//! C: cpio/cpio.c (the Windows-only cpio_windows.c is not ported yet).

mod archive_out;
mod cmdline;
mod cpio;
mod fe;
mod sys;

use archive::entry::{Entry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFREG};
use archive::util::*;
use archive::{ArchiveRead, ArchiveWrite, Status};
use archive_out::OutArchive;
use cmdline::{cpio_getopt, owner_parse};
use cpio::*;
use fe::{ArchiveMatch, ArchiveReadDisk, ArchiveWriteDisk};
use libarchive_fe::err;
use libarchive_fe::line_reader::LineReader;
use libarchive_fe::{lafe_errc, lafe_warnc, lossy};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::sync::atomic::{AtomicI64, Ordering};

/// `BSDCPIO_VERSION_STRING`.
const BSDCPIO_VERSION_STRING: &str = "3.8.4";

// The short options of the `switch` in main().
const O_0: i32 = b'0' as i32;
const O_6: i32 = b'6' as i32;
const O_7: i32 = b'7' as i32;
const O_UA: i32 = b'A' as i32;
const O_A: i32 = b'a' as i32;
const O_UB: i32 = b'B' as i32;
const O_UC: i32 = b'C' as i32;
const O_C: i32 = b'c' as i32;
const O_D: i32 = b'd' as i32;
const O_UE: i32 = b'E' as i32;
const O_UF: i32 = b'F' as i32;
const O_F: i32 = b'f' as i32;
const O_UH: i32 = b'H' as i32;
const O_H: i32 = b'h' as i32;
const O_UI: i32 = b'I' as i32;
const O_I: i32 = b'i' as i32;
const O_UJ: i32 = b'J' as i32;
const O_J: i32 = b'j' as i32;
const O_UL: i32 = b'L' as i32;
const O_L: i32 = b'l' as i32;
const O_M: i32 = b'm' as i32;
const O_N: i32 = b'n' as i32;
const O_UO: i32 = b'O' as i32;
const O_O: i32 = b'o' as i32;
const O_P: i32 = b'p' as i32;
const O_UR: i32 = b'R' as i32;
const O_R: i32 = b'r' as i32;
const O_T: i32 = b't' as i32;
const O_U: i32 = b'u' as i32;
const O_UV: i32 = b'V' as i32;
const O_V: i32 = b'v' as i32;
const O_Y: i32 = b'y' as i32;
const O_UZ: i32 = b'Z' as i32;
const O_Z: i32 = b'z' as i32;

/// Write `b` to stderr (unbuffered like the C `stderr`).
fn eprint_b(b: &[u8]) {
    let mut e = std::io::stderr().lock();
    let _ = e.write_all(b);
    let _ = e.flush();
}

/// Write `b` to the (locked) stdout.
fn print_b(b: &[u8]) {
    let _ = std::io::stdout().lock().write_all(b);
}

/// glibc prints a NULL `%s` argument as `(null)`.
fn es(s: Option<String>) -> String {
    s.unwrap_or_else(|| "(null)".to_string())
}

fn or_null(b: Option<&[u8]>) -> &[u8] {
    b.unwrap_or(b"(null)")
}

fn bytes_to_str(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn os(b: &[u8]) -> &OsStr {
    OsStr::from_bytes(b)
}

// C: cpio/cpio.c:130
fn main() {
    let argv: Vec<Vec<u8>> = std::env::args_os().map(|a| a.into_vec()).collect();
    let mut cpio = Cpio::new(argv.clone());

    // Ignore SIGPIPE, do not ignore SIGCHLD.
    sys::setup_signals();

    // Set lafe_progname before calling lafe_warnc.
    err::setprogname(argv.first().map(|a| bytes_to_str(a)).as_deref(), "bsdcpio");

    if !sys::setlocale_default() {
        lafe_warnc!(0, "Failed to set default locale");
    }

    cpio.uid_override = -1;
    cpio.uname_override = None;
    cpio.gid_override = -1;
    cpio.gname_override = None;
    cpio.mode = 0;
    cpio.verbose = 0;
    cpio.compress = 0;
    cpio.extract_flags = ARCHIVE_EXTRACT_NO_AUTODIR;
    cpio.extract_flags |= ARCHIVE_EXTRACT_NO_OVERWRITE_NEWER;
    cpio.extract_flags |= ARCHIVE_EXTRACT_SECURE_SYMLINKS;
    cpio.extract_flags |= ARCHIVE_EXTRACT_SECURE_NODOTDOT;
    cpio.extract_flags |= ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS;
    cpio.extract_flags |= ARCHIVE_EXTRACT_PERM;
    cpio.extract_flags |= ARCHIVE_EXTRACT_FFLAGS;
    cpio.extract_flags |= ARCHIVE_EXTRACT_ACL;
    if sys::geteuid() == 0 {
        cpio.extract_flags |= ARCHIVE_EXTRACT_OWNER;
    }
    cpio.bytes_per_block = 512;
    cpio.filename = None;

    cpio.matching = Some(ArchiveMatch::new());

    loop {
        let opt = cpio_getopt(&mut cpio);
        if opt == -1 {
            break;
        }
        match opt {
            O_0 => cpio.option_null = true, // GNU convention: --null, -0
            O_6 => cpio.option_pwb = 1,     // in/out: assume/create 6th edition (PWB) format
            O_7 => cpio.format = Some(b"bin".to_vec()), // out: create archive using 7th Edition binary format
            O_UA => cpio.option_append = 1,             // NetBSD/OpenBSD
            O_A => cpio.option_atime_restore = 1,       // POSIX 1997
            O_UB => cpio.bytes_per_block = 5120,        // POSIX 1997
            OPTION_B64ENCODE => cpio.add_filter = opt,
            O_UC => {
                // NetBSD/OpenBSD
                let arg = cpio.argument.clone().unwrap_or_default();
                let (v, end, range) = cmdline::strtol10(&arg);
                let t = v as i32;
                if range || t <= 0 || arg.is_empty() || end != arg.len() {
                    lafe_errc!(1, 0, "Invalid blocksize: {}", lossy(&arg));
                }
                cpio.bytes_per_block = t;
            }
            O_C => cpio.format = Some(b"odc".to_vec()), // POSIX 1997
            O_D => cpio.extract_flags &= !ARCHIVE_EXTRACT_NO_AUTODIR, // POSIX 1997
            O_UE => {
                // NetBSD/OpenBSD
                let arg = cpio.argument.clone().unwrap_or_default();
                let m = cpio.matching.as_mut().expect("matching");
                if m.include_pattern_from_file(&arg, cpio.option_null) != Status::Ok {
                    lafe_errc!(
                        1,
                        0,
                        "Error : {}",
                        es(m.archive.error_string().map(str::to_string))
                    );
                }
            }
            O_UF => cpio.filename = cpio.argument.clone(), // NetBSD/OpenBSD/GNU cpio
            O_F => {
                // POSIX 1997
                let arg = cpio.argument.clone().unwrap_or_default();
                let m = cpio.matching.as_mut().expect("matching");
                if m.exclude_pattern(&arg[..]) != Status::Ok {
                    lafe_errc!(
                        1,
                        0,
                        "Error : {}",
                        es(m.archive.error_string().map(str::to_string))
                    );
                }
            }
            OPTION_GRZIP => cpio.compress = opt,
            O_UH => cpio.format = cpio.argument.clone(), // GNU cpio (also --format)
            O_H => long_help(),
            O_UI => cpio.filename = cpio.argument.clone(), // NetBSD/OpenBSD
            O_I => {
                // POSIX 1997
                if cpio.mode != 0 {
                    lafe_errc!(1, 0, "Cannot use both -i and -{}", cpio.mode as u8 as char);
                }
                cpio.mode = opt;
            }
            O_UJ => cpio.compress = opt, // GNU tar, others
            O_J => cpio.compress = opt,  // GNU tar, others
            OPTION_INSECURE => {
                cpio.extract_flags &= !ARCHIVE_EXTRACT_SECURE_SYMLINKS;
                cpio.extract_flags &= !ARCHIVE_EXTRACT_SECURE_NODOTDOT;
                cpio.extract_flags &= !ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS;
            }
            O_UL => cpio.option_follow_links = 1, // GNU cpio
            O_L => cpio.option_link = 1,          // POSIX 1997
            OPTION_LRZIP | OPTION_LZ4 | OPTION_LZMA | OPTION_LZOP | OPTION_ZSTD => {
                cpio.compress = opt
            }
            O_M => cpio.extract_flags |= ARCHIVE_EXTRACT_TIME, // POSIX 1997
            O_N => cpio.option_numeric_uid_gid = 1,            // GNU cpio
            OPTION_NO_PRESERVE_OWNER => cpio.extract_flags &= !ARCHIVE_EXTRACT_OWNER, // GNU cpio
            O_UO => cpio.filename = cpio.argument.clone(),     // GNU cpio
            O_O => {
                // POSIX 1997
                if cpio.mode != 0 {
                    lafe_errc!(1, 0, "Cannot use both -o and -{}", cpio.mode as u8 as char);
                }
                cpio.mode = opt;
            }
            O_P => {
                // POSIX 1997
                if cpio.mode != 0 {
                    lafe_errc!(1, 0, "Cannot use both -p and -{}", cpio.mode as u8 as char);
                }
                cpio.mode = opt;
                cpio.extract_flags &= !ARCHIVE_EXTRACT_SECURE_NODOTDOT;
                cpio.extract_flags &= !ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS;
            }
            OPTION_PASSPHRASE => cpio.passphrase = cpio.argument.clone(),
            OPTION_PRESERVE_OWNER => cpio.extract_flags |= ARCHIVE_EXTRACT_OWNER,
            OPTION_QUIET => cpio.quiet = 1, // GNU cpio
            O_UR => {
                // GNU cpio, also --owner
                let mut owner = CpioOwner::default();
                let spec = cpio.argument.clone().unwrap_or_default();
                if let Err(m) = owner_parse(&spec, &mut owner) {
                    lafe_warnc!(-1, "{}", lossy(&m));
                    usage();
                }
                if owner.uid != -1 {
                    cpio.uid_override = owner.uid;
                }
                if owner.uname.is_some() {
                    cpio.uname_override = owner.uname;
                }
                if owner.gid != -1 {
                    cpio.gid_override = owner.gid;
                }
                if owner.gname.is_some() {
                    cpio.gname_override = owner.gname;
                }
            }
            O_R => cpio.option_rename = 1, // POSIX 1997
            O_T => cpio.option_list = 1,   // POSIX 1997
            O_U => cpio.extract_flags &= !ARCHIVE_EXTRACT_NO_OVERWRITE_NEWER, // POSIX 1997
            OPTION_UUENCODE => cpio.add_filter = opt,
            O_V => cpio.verbose += 1,    // POSIX 1997
            O_UV => cpio.dot += 1,       // GNU cpio
            OPTION_VERSION => version(), // GNU convention
            // cpio_getopt() handles -W specially, so it's not available here.
            O_Y => cpio.compress = opt,  // tar convention
            O_UZ => cpio.compress = opt, // tar convention
            O_Z => cpio.compress = opt,  // tar convention
            _ => usage(),
        }
    }

    // Sanity-check args, error out on nonsensical combinations.
    // -t implies -i if no mode was specified.
    if cpio.option_list != 0 && cpio.mode == 0 {
        cpio.mode = b'i' as i32;
    }
    // -t requires -i
    if cpio.option_list != 0 && cpio.mode != b'i' as i32 {
        lafe_errc!(1, 0, "Option -t requires -i");
    }
    // -n requires -it
    if cpio.option_numeric_uid_gid != 0 && cpio.option_list == 0 {
        lafe_errc!(1, 0, "Option -n requires -it");
    }
    // Can only specify format when writing
    if cpio.format.is_some() && cpio.mode != b'o' as i32 {
        lafe_errc!(1, 0, "Option --format requires -o");
    }
    // -l requires -p
    if cpio.option_link != 0 && cpio.mode != b'p' as i32 {
        lafe_errc!(1, 0, "Option -l requires -p");
    }
    // -v overrides -V
    if cpio.dot != 0 && cpio.verbose != 0 {
        cpio.dot = 0;
    }
    // TODO: Flag other nonsensical combinations.

    match cpio.mode as u8 {
        b'o' => {
            if cpio.format.is_none() {
                if cpio.option_pwb != 0 {
                    cpio.format = Some(b"pwb".to_vec());
                } else {
                    cpio.format = Some(b"cpio".to_vec());
                }
            }
            mode_out(&mut cpio);
        }
        b'i' => {
            while let Some(a) = cpio.argv.get(cpio.argv_pos).cloned() {
                let m = cpio.matching.as_mut().expect("matching");
                if m.include_pattern(&a[..]) != Status::Ok {
                    lafe_errc!(
                        1,
                        0,
                        "Error : {}",
                        es(m.archive.error_string().map(str::to_string))
                    );
                }
                cpio.argv_pos += 1;
            }
            if cpio.option_list != 0 {
                mode_list(&mut cpio);
            } else {
                mode_in(&mut cpio);
            }
            // NOTREACHED
        }
        b'p' => {
            let dest = match cpio.argv.get(cpio.argv_pos) {
                Some(d) if !d.is_empty() => d.clone(),
                _ => lafe_errc!(1, 0, "-p mode requires a target directory"),
            };
            mode_pass(&mut cpio, &dest);
        }
        _ => lafe_errc!(1, 0, "Must specify at least one of -i, -o, or -p"),
    }

    cpio.matching = None;
    cpio.uname_cache = None;
    cpio.uname_override = None;
    cpio.gname_cache = None;
    cpio.gname_override = None;
    if let Some(rd) = cpio.archive_read_disk.as_mut() {
        rd.close();
    }
    cpio.archive_read_disk = None;
    cpio.destdir = None;

    err::exit(cpio.return_value);
}

// C: cpio/cpio.c:373
fn usage() -> ! {
    let p = err::getprogname();

    eprint_b(b"Brief Usage:\n");
    eprint_b(format!("  List:    {} -it < archive\n", p).as_bytes());
    eprint_b(format!("  Extract: {} -i < archive\n", p).as_bytes());
    eprint_b(format!("  Create:  {} -o < filenames > archive\n", p).as_bytes());
    eprint_b(format!("  Help:    {} --help\n", p).as_bytes());
    err::exit(1)
}

// C: cpio/cpio.c:387
const LONG_HELP_MSG: &str = concat!(
    "First option must be a mode specifier:\n",
    "  -i Input  -o Output  -p Pass\n",
    "Common Options:\n",
    "  -v Verbose filenames     -V  one dot per file\n",
    "Create: %p -o [options]  < [list of files] > [archive]\n",
    "  -J,-y,-z,--lzma  Compress archive with xz/bzip2/gzip/lzma\n",
    "  --format {pwb|bin|odc|newc|ustar}  Select archive format\n",
    "List: %p -it < [archive]\n",
    "Extract: %p -i [options] < [archive]\n"
);

/// Note that the word 'bsdcpio' will always appear in the first line of output.
// C: cpio/cpio.c:413
fn long_help() -> ! {
    let prog = err::getprogname();
    let mut out: Vec<u8> = Vec::new();

    let p = if prog != "bsdcpio" { "(bsdcpio)" } else { "" };
    out.extend_from_slice(format!("{}{}: manipulate archive files\n", prog, p).as_bytes());

    let msg = LONG_HELP_MSG.as_bytes();
    let mut i = 0;
    while i < msg.len() {
        if msg[i] == b'%' {
            if msg.get(i + 1) == Some(&b'p') {
                out.extend_from_slice(prog.as_bytes());
                i += 1;
            } else {
                out.push(b'%');
            }
        } else {
            out.push(msg[i]);
        }
        i += 1;
    }
    print_b(&out);
    version()
}

// C: cpio/cpio.c:437
fn version() -> ! {
    print_b(
        format!(
            "bsdcpio {} - {} \n",
            BSDCPIO_VERSION_STRING,
            archive_version_details()
        )
        .as_bytes(),
    );
    err::exit(0)
}

/// `"%lu %s\n"` block-count report on stderr.
fn report_blocks(bytes: i64) {
    let blocks = (bytes + 511) / 512;
    eprint_b(
        format!(
            "{} {}\n",
            blocks as u64,
            if blocks == 1 { "block" } else { "blocks" }
        )
        .as_bytes(),
    );
}

// C: cpio/cpio.c:446
fn mode_out(cpio: &mut Cpio) {
    if cpio.option_append != 0 {
        lafe_errc!(1, 0, "Append mode not yet supported.");
    }

    let mut rd = ArchiveReadDisk::new();
    if cpio.option_follow_links != 0 {
        rd.set_symlink_logical();
    } else {
        rd.set_symlink_physical();
    }
    rd.set_standard_lookup();
    cpio.archive_read_disk = Some(rd);

    let mut a = ArchiveWrite::new();
    let r = match cpio.compress {
        OPTION_GRZIP => archive::write::filter::grzip::add(&mut a),
        O_UJ => archive::write::filter::xz::add(&mut a),
        OPTION_LRZIP => archive::write::filter::lrzip::add(&mut a),
        OPTION_LZ4 => archive::write::filter::lz4::add(&mut a),
        OPTION_LZMA => archive::write::filter::xz::add_lzma(&mut a),
        OPTION_LZOP => archive::write::filter::lzop::add(&mut a),
        OPTION_ZSTD => archive::write::filter::zstd::add(&mut a),
        O_J | O_Y => archive::write::filter::bzip2::add(&mut a),
        O_Z => archive::write::filter::gzip::add(&mut a),
        O_UZ => archive::write::filter::compress::add(&mut a),
        _ => archive::write::filter::none::add(&mut a),
    };
    if r < Status::Warn {
        lafe_errc!(1, 0, "Requested compression not available");
    }
    let r = match cpio.add_filter {
        0 => Status::Ok,
        OPTION_B64ENCODE => archive::write::filter::b64encode::add(&mut a),
        OPTION_UUENCODE => archive::write::filter::uuencode::add(&mut a),
        _ => r, // C leaves `r` untouched for any other value (never happens)
    };
    if r < Status::Warn {
        lafe_errc!(1, 0, "Requested filter not available");
    }
    let format = bytes_to_str(cpio.format.as_deref().unwrap_or(b""));
    let r = a.set_format_by_name(&format);
    if r != Status::Ok {
        lafe_errc!(1, 0, "{}", es(a.error_string().map(str::to_string)));
    }
    a.set_bytes_per_block(cpio.bytes_per_block);
    let mut lr = archive::entry::link_resolver::LinkResolver::new();
    lr.set_strategy(a.archive_format);
    cpio.linkresolver = Some(lr);
    let r = if let Some(p) = &cpio.passphrase {
        a.set_passphrase(Some(&bytes_to_str(p)))
    } else {
        a.set_passphrase_callback(Box::new(|_a| passphrase_callback()))
    };
    if r != Status::Ok {
        lafe_errc!(1, 0, "{}", es(a.error_string().map(str::to_string)));
    }

    // The main loop:  Copy each file into the output archive.
    let fname = cpio.filename.as_deref().map(bytes_to_str);
    let r = a.open_filename(fname.as_deref());
    if r != Status::Ok {
        lafe_errc!(1, 0, "{}", es(a.error_string().map(str::to_string)));
    }
    cpio.archive = Some(OutArchive::Write(Box::new(a)));
    let mut lr = LineReader::new("-", cpio.option_null);
    while let Some(p) = lr.next_line() {
        file_to_archive(cpio, &p);
    }

    // The hardlink detection may have queued up a couple of entries
    // that can now be flushed.
    let mut entry: Option<Entry> = None;
    let mut spare: Option<Entry> = None;
    cpio.linkresolver
        .as_mut()
        .expect("linkresolver")
        .linkify(&mut entry, &mut spare);
    while let Some(mut e) = entry.take() {
        entry_to_archive(cpio, &mut e);
        cpio.linkresolver
            .as_mut()
            .expect("linkresolver")
            .linkify(&mut entry, &mut spare);
    }

    let arch = cpio.archive.as_mut().expect("archive");
    let r = arch.close();
    if cpio.dot != 0 {
        eprint_b(b"\n");
    }
    if r != Status::Ok {
        lafe_errc!(1, 0, "{}", es(arch.error_string()));
    }

    if cpio.quiet == 0 {
        report_blocks(arch.filter_bytes(0));
    }
    cpio.archive = None;
    cpio.linkresolver = None;
}

// C: cpio/cpio.c:578
fn remove_leading_slash(p: &[u8]) -> &[u8] {
    let at = |i: usize| p.get(i).copied().unwrap_or(0);
    let mut i = 0usize;

    // Remove leading "//./" or "//?/" or "//?/UNC/" (absolute path prefixes used by Windows API)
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
            i += 8;
        } else {
            i += 4;
        }
    }
    loop {
        let rp = i;
        // Remove leading drive letter from archives created on Windows.
        if at(i).is_ascii_alphabetic() && at(i + 1) == b':' {
            i += 2;
        }
        // Remove leading "/../", "//", etc.
        while at(i) == b'/' || at(i) == b'\\' {
            if at(i + 1) == b'.' && at(i + 2) == b'.' && (at(i + 3) == b'/' || at(i + 3) == b'\\') {
                i += 3; // Remove "/..", leave "/" for next pass.
            } else {
                i += 1; // Remove "/".
            }
        }
        if rp == i {
            break;
        }
    }
    &p[i.min(p.len())..]
}

/// This is used by both out mode (to copy objects from disk into an archive) and pass mode
/// (to copy objects from disk to an archive_write_disk "archive").
// C: cpio/cpio.c:630
fn file_to_archive(cpio: &mut Cpio, srcpath: &[u8]) -> i32 {
    // Create an archive_entry describing the source file.
    let mut entry = Entry::new();
    entry.copy_sourcepath(srcpath);
    let rd = cpio.archive_read_disk.as_mut().expect("archive_read_disk");
    let r = rd.entry_from_file(&mut entry, -1, None);
    if r < Status::Failed {
        lafe_errc!(
            1,
            0,
            "{}",
            es(rd.archive.error_string().map(str::to_string))
        );
    }
    if r < Status::Ok {
        lafe_warnc!(0, "{}", es(rd.archive.error_string().map(str::to_string)));
    }
    if r <= Status::Failed {
        cpio.return_value = 1;
        return r as i32;
    }
    let mut r = r as i32;

    if cpio.uid_override >= 0 {
        entry.set_uid(cpio.uid_override as i64);
    }
    // C: tests gname_override here (not uname_override) before setting the uname.
    if cpio.gname_override.is_some() {
        entry.set_uname(cpio.uname_override.clone());
    }
    if cpio.gid_override >= 0 {
        entry.set_gid(cpio.gid_override as i64);
    }
    if cpio.gname_override.is_some() {
        entry.set_gname(cpio.gname_override.clone());
    }

    // Generate a destination path for this entry.  "destination path" is the name to
    // which it will be copied in pass mode or the name that will go into the archive in
    // output mode.
    let mut destpath: Option<Vec<u8>> = Some(srcpath.to_vec());
    if let Some(destdir) = &cpio.destdir {
        let mut d = destdir.clone();
        d.extend_from_slice(remove_leading_slash(srcpath));
        destpath = Some(d);
    }
    if cpio.option_rename != 0 {
        destpath = cpio_rename(destpath.as_deref().unwrap_or(b""));
    }
    let destpath = match destpath {
        None => return 0,
        Some(d) => d,
    };
    entry.copy_pathname(&destpath);

    // If we're trying to preserve hardlinks, match them here.
    let mut e = Some(entry);
    let mut spare: Option<Entry> = None;
    if let Some(lr) = cpio.linkresolver.as_mut() {
        if e.as_ref().expect("entry").filetype() != AE_IFDIR {
            lr.linkify(&mut e, &mut spare);
        }
    }

    if let Some(mut en) = e {
        r = entry_to_archive(cpio, &mut en);
        if let Some(mut sp) = spare {
            if r == 0 {
                r = entry_to_archive(cpio, &mut sp);
            }
        }
    }
    r
}

// C: cpio/cpio.c:719
fn entry_to_archive(cpio: &mut Cpio, entry: &mut Entry) -> i32 {
    let destpath: Vec<u8> = or_null(entry.pathname()).to_vec();
    let srcpath: Vec<u8> = or_null(entry.sourcepath()).to_vec();
    let mut file: Option<File> = None;

    // Print out the destination name to the user.
    if cpio.verbose != 0 {
        eprint_b(&destpath);
    }
    if cpio.dot != 0 {
        eprint_b(b".");
    }

    // Option_link only makes sense in pass mode and for regular files.  Also note: if a link
    // operation fails because of cross-device restrictions, we'll fall back to copy mode for
    // that entry.
    if cpio.option_link != 0 && entry.filetype() == AE_IFREG {
        // Save the original entry in case we need it later.
        let mut t = entry.clone();
        // Note: link(2) doesn't create parent directories, so we use archive_write_header()
        // instead as a convenience.
        t.set_hardlink(&srcpath[..]);
        // This is a straight link that carries no data.
        t.set_size(0);
        let arch = cpio.archive.as_mut().expect("archive");
        let r = arch.write_header(&mut t);
        if r != Status::Ok {
            lafe_warnc!(arch.errno(), "{}", es(arch.error_string()));
        }
        if r == Status::Fatal {
            err::exit(1);
        }
        if r != Status::Ok && arch.errno() == libc::EXDEV {
            // Cross-device link:  Just fall through and use the original entry to copy the
            // file over.
            lafe_warnc!(0, "Copying file instead");
        } else {
            return 0;
        }
    }

    // Make sure we can open the file (if necessary) before trying to write the header.
    'body: {
        if entry.filetype() == AE_IFREG {
            if entry.size() > 0 {
                match File::open(os(&srcpath)) {
                    Ok(f) => file = Some(f),
                    Err(e) => {
                        lafe_warnc!(
                            e.raw_os_error().unwrap_or(0),
                            "{}: could not open file",
                            lossy(&srcpath)
                        );
                        break 'body;
                    }
                }
            }
        } else {
            entry.set_size(0);
        }

        let arch = cpio.archive.as_mut().expect("archive");
        let r = arch.write_header(entry);

        if r != Status::Ok {
            lafe_warnc!(
                arch.errno(),
                "{}: {}",
                lossy(&srcpath),
                es(arch.error_string())
            );
        }

        if r == Status::Fatal {
            err::exit(1);
        }

        if r >= Status::Warn && entry.size() > 0 {
            if let Some(f) = file.as_mut() {
                let mut bytes_read = f.read(&mut cpio.buff[..]).map(|n| n as isize).unwrap_or(-1);
                while bytes_read > 0 {
                    let bytes_write = arch.write_data(&cpio.buff[..bytes_read as usize]);
                    if bytes_write < 0 {
                        lafe_errc!(1, arch.errno(), "{}", es(arch.error_string()));
                    }
                    if bytes_write < bytes_read {
                        lafe_warnc!(
                            0,
                            "Truncated write; file may have grown while being archived."
                        );
                    }
                    bytes_read = f.read(&mut cpio.buff[..]).map(|n| n as isize).unwrap_or(-1);
                }
            }
        }

        file = restore_time(cpio, entry, &srcpath, file);
    }

    // cleanup:
    if cpio.verbose != 0 {
        eprint_b(b"\n");
    }
    drop(file);
    0
}

// C: cpio/cpio.c:849
fn restore_time(cpio: &mut Cpio, entry: &Entry, name: &[u8], fd: Option<File>) -> Option<File> {
    if cpio.option_atime_restore == 0 {
        return fd;
    }

    let mtime = (entry.mtime(), entry.mtime_nsec());
    let atime = (entry.atime(), entry.atime_nsec());

    if let Some(f) = &fd {
        if sys::futimes(f.as_raw_fd(), atime, mtime) {
            return fd;
        }
    }
    // Some platform cannot restore access times if the file descriptor is still opened.
    drop(fd);

    if let Err(e) = sys::lutimes(name, atime, mtime) {
        lafe_warnc!(e, "Can't update time for {}", lossy(name));
    }
    None
}

// C: cpio/cpio.c:894
fn mode_in(cpio: &mut Cpio) -> ! {
    let mut ext = ArchiveWriteDisk::new();
    let r = ext.set_options(cpio.extract_flags);
    if r != Status::Ok {
        lafe_errc!(
            1,
            0,
            "{}",
            es(ext.archive.error_string().map(str::to_string))
        );
    }
    let mut a = ArchiveRead::new();
    a.support_filter_all();
    a.support_format_all();
    if cpio.option_pwb != 0 {
        a.set_options(Some("pwb"));
    }
    let r = if let Some(p) = &cpio.passphrase {
        a.add_passphrase(Some(&bytes_to_str(p)))
    } else {
        a.set_passphrase_callback(Box::new(|_a| passphrase_callback()))
    };
    if r != Status::Ok {
        lafe_errc!(1, 0, "{}", es(a.error_string().map(str::to_string)));
    }

    let fname = cpio.filename.as_deref().map(bytes_to_str);
    if a.open_filename(fname.as_deref(), cpio.bytes_per_block as usize) != Status::Ok {
        lafe_errc!(1, a.errno(), "{}", es(a.error_string().map(str::to_string)));
    }
    let mut entry = Entry::new();
    loop {
        let r = a.next_header2(&mut entry);
        if r == Status::Eof {
            break;
        }
        if r != Status::Ok {
            lafe_errc!(1, a.errno(), "{}", es(a.error_string().map(str::to_string)));
        }
        if cpio
            .matching
            .as_mut()
            .expect("matching")
            .path_excluded(Some(&entry))
            != 0
        {
            continue;
        }
        let destpath: Option<Vec<u8>>;
        if cpio.option_rename != 0 {
            destpath = cpio_rename(entry.pathname().unwrap_or(b""));
            entry.set_pathname(destpath.clone());
        } else {
            destpath = entry.pathname().map(|p| p.to_vec());
        }
        let destpath = match destpath {
            None => continue,
            Some(d) => d,
        };
        if cpio.verbose != 0 {
            let mut l = destpath.clone();
            l.push(b'\n');
            eprint_b(&l);
        }
        if cpio.dot != 0 {
            eprint_b(b".");
        }
        if cpio.uid_override >= 0 {
            entry.set_uid(cpio.uid_override as i64);
        }
        if cpio.uname_override.is_some() {
            entry.set_uname(cpio.uname_override.clone());
        }
        if cpio.gid_override >= 0 {
            entry.set_gid(cpio.gid_override as i64);
        }
        if cpio.gname_override.is_some() {
            entry.set_gname(cpio.gname_override.clone());
        }
        let r = ext.write_header(&mut entry);
        if r != Status::Ok {
            let mut l = or_null(entry.pathname()).to_vec();
            l.extend_from_slice(b": ");
            l.extend_from_slice(es(ext.archive.error_string().map(str::to_string)).as_bytes());
            l.push(b'\n');
            eprint_b(&l);
            cpio.return_value = 1;
        } else if !entry.size_is_set() || entry.size() > 0 {
            let r = extract_data(&mut a, &mut ext);
            if r != 0 {
                cpio.return_value = 1;
            }
        }
    }
    let r = a.close();
    if cpio.dot != 0 {
        eprint_b(b"\n");
    }
    if r != Status::Ok {
        lafe_errc!(1, 0, "{}", es(a.error_string().map(str::to_string)));
    }
    let r = ext.close();
    if r != Status::Ok {
        lafe_errc!(
            1,
            0,
            "{}",
            es(ext.archive.error_string().map(str::to_string))
        );
    }
    if cpio.quiet == 0 {
        report_blocks(a.filter_bytes(0));
    }
    drop(a);
    #[allow(clippy::drop_non_drop)] // `ArchiveWriteDisk` is still a pending stub without Drop
    drop(ext);
    err::exit(cpio.return_value)
}

/// Exits if there's a fatal error.  Returns ARCHIVE_OK if everything is kosher.
// C: cpio/cpio.c:1015
fn extract_data(ar: &mut ArchiveRead, aw: &mut ArchiveWriteDisk) -> i32 {
    loop {
        let (r, block, offset) = ar.read_data_block();
        if r == Status::Eof {
            return 0;
        }
        if r != Status::Ok {
            lafe_warnc!(ar.errno(), "{}", es(ar.error_string().map(str::to_string)));
            err::exit(1);
        }
        let r = aw.write_data_block(block, offset) as i32;
        if r != 0 {
            lafe_warnc!(
                aw.archive.errno(),
                "{}",
                es(aw.archive.error_string().map(str::to_string))
            );
            return r;
        }
    }
}

// C: cpio/cpio.c:1040
fn mode_list(cpio: &mut Cpio) -> ! {
    let mut a = ArchiveRead::new();
    a.support_filter_all();
    a.support_format_all();
    if cpio.option_pwb != 0 {
        a.set_options(Some("pwb"));
    }
    let r = if let Some(p) = &cpio.passphrase {
        a.add_passphrase(Some(&bytes_to_str(p)))
    } else {
        a.set_passphrase_callback(Box::new(|_a| passphrase_callback()))
    };
    if r != Status::Ok {
        lafe_errc!(1, 0, "{}", es(a.error_string().map(str::to_string)));
    }

    let fname = cpio.filename.as_deref().map(bytes_to_str);
    if a.open_filename(fname.as_deref(), cpio.bytes_per_block as usize) != Status::Ok {
        lafe_errc!(1, a.errno(), "{}", es(a.error_string().map(str::to_string)));
    }
    let mut entry = Entry::new();
    loop {
        let r = a.next_header2(&mut entry);
        if r == Status::Eof {
            break;
        }
        if r != Status::Ok {
            lafe_errc!(1, a.errno(), "{}", es(a.error_string().map(str::to_string)));
        }
        if cpio
            .matching
            .as_mut()
            .expect("matching")
            .path_excluded(Some(&entry))
            != 0
        {
            continue;
        }
        if cpio.verbose != 0 {
            list_item_verbose(cpio, &mut entry);
        } else {
            let mut l = or_null(entry.pathname()).to_vec();
            l.push(b'\n');
            print_b(&l);
        }
    }
    let r = a.close();
    if r != Status::Ok {
        lafe_errc!(1, 0, "{}", es(a.error_string().map(str::to_string)));
    }
    if cpio.quiet == 0 {
        report_blocks(a.filter_bytes(0));
    }
    drop(a);
    err::exit(0)
}

/// Pad `s` on the left to `w` bytes (`%Ns`).
fn pad_l(s: &[u8], w: usize) -> Vec<u8> {
    let mut v = vec![b' '; w.saturating_sub(s.len())];
    v.extend_from_slice(s);
    v
}

/// Pad `s` on the right to `w` bytes (`%-Ns`).
fn pad_r(s: &[u8], w: usize) -> Vec<u8> {
    let mut v = s.to_vec();
    v.resize(v.len().max(w), b' ');
    v
}

static NOW: AtomicI64 = AtomicI64::new(0);

/// Display information about the current file.
///
/// The format here roughly duplicates the output of 'ls -l'.  This is based on SUSv2, where
/// 'tar tv' is documented as listing additional information in an "unspecified format," and
/// 'pax -l' is documented as using the same format as 'ls -l'.
// C: cpio/cpio.c:1098
fn list_item_verbose(cpio: &mut Cpio, entry: &mut Entry) {
    let mut now = NOW.load(Ordering::Relaxed);
    if now == 0 {
        now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        NOW.store(now, Ordering::Relaxed);
    }

    let uname: Vec<u8>;
    let gname: Vec<u8>;
    if cpio.option_numeric_uid_gid != 0 {
        // Format numeric uid/gid for display.
        uname = cpio_i64toa(entry.uid()).into_bytes();
        gname = cpio_i64toa(entry.gid()).into_bytes();
    } else {
        // Use uname if it's present, else lookup name from uid.
        uname = match entry.uname() {
            Some(u) => u.to_vec(),
            None => lookup_uname(cpio, entry.uid() as u32),
        };
        // Use gname if it's present, else lookup name from gid.
        gname = match entry.gname() {
            Some(g) => g.to_vec(),
            None => lookup_gname(cpio, entry.gid() as u32),
        };
    }

    // Print device number or file size.
    let size: String = if entry.filetype() == AE_IFCHR || entry.filetype() == AE_IFBLK {
        format!("{},{}", entry.rdevmajor(), entry.rdevminor())
    } else {
        cpio_i64toa(entry.size())
    };

    // Format the time using 'ls -l' conventions.
    let mtime = entry.mtime();
    let half_year = 365 * 86400 / 2;
    let d = mtime.wrapping_sub(now);
    let fmt: &[u8] = if d > half_year || d < -half_year {
        if cpio.day_first != 0 {
            b"%e %b  %Y"
        } else {
            b"%b %e  %Y"
        }
    } else if cpio.day_first != 0 {
        b"%e %b %H:%M"
    } else {
        b"%b %e %H:%M"
    };
    let date = match sys::localtime_strftime(mtime, fmt) {
        Some(d) => d,
        None => b"invalid mtime".to_vec(),
    };

    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&entry.to_strmode());
    out.extend_from_slice(format!("{:>3}", entry.nlink()).as_bytes());
    out.push(b' ');
    out.extend_from_slice(&pad_r(&uname, 8));
    out.push(b' ');
    out.extend_from_slice(&pad_r(&gname, 8));
    out.push(b' ');
    out.extend_from_slice(&pad_l(size.as_bytes(), 8));
    out.push(b' ');
    out.extend_from_slice(&pad_l(&date, 12));
    out.push(b' ');
    out.extend_from_slice(or_null(entry.pathname()));

    // Extra information for links.
    if let Some(h) = entry.hardlink() {
        // Hard link
        out.extend_from_slice(b" link to ");
        out.extend_from_slice(h);
    } else if let Some(s) = entry.symlink() {
        // Symbolic link
        out.extend_from_slice(b" -> ");
        out.extend_from_slice(s);
    }
    out.push(b'\n');
    print_b(&out);
}

// C: cpio/cpio.c:1177
fn mode_pass(cpio: &mut Cpio, destdir: &[u8]) {
    // Ensure target dir has a trailing '/' to simplify path surgery.
    let mut dd = destdir.to_vec();
    if dd.is_empty() || dd[dd.len() - 1] != b'/' {
        dd.push(b'/');
    }
    cpio.destdir = Some(dd);

    let mut a = ArchiveWriteDisk::new();
    let r = a.set_options(cpio.extract_flags);
    if r != Status::Ok {
        lafe_errc!(1, 0, "{}", es(a.archive.error_string().map(str::to_string)));
    }
    cpio.linkresolver = Some(archive::entry::link_resolver::LinkResolver::new());
    a.set_standard_lookup();
    cpio.archive = Some(OutArchive::Disk(Box::new(a)));

    let mut rd = ArchiveReadDisk::new();
    if cpio.option_follow_links != 0 {
        rd.set_symlink_logical();
    } else {
        rd.set_symlink_physical();
    }
    rd.set_standard_lookup();
    cpio.archive_read_disk = Some(rd);

    let mut lr = LineReader::new("-", cpio.option_null);
    while let Some(p) = lr.next_line() {
        file_to_archive(cpio, &p);
    }

    cpio.linkresolver = None;
    let arch = cpio.archive.as_mut().expect("archive");
    let r = arch.close();
    if cpio.dot != 0 {
        eprint_b(b"\n");
    }
    if r != Status::Ok {
        lafe_errc!(1, 0, "{}", es(arch.error_string()));
    }

    if cpio.quiet == 0 {
        report_blocks(arch.filter_bytes(0));
    }

    cpio.archive = None;
}

/// Prompt for a new name for this entry.  Returns the new name or `None` if the entry should
/// not be copied.  This implements the semantics defined in POSIX.1-1996, which specifies
/// that an input of '.' means the name should be unchanged.  GNU cpio treats '.' as a
/// literal new name.
// C: cpio/cpio.c:1239
fn cpio_rename(name: &[u8]) -> Option<Vec<u8>> {
    let mut t = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    {
        Ok(t) => t,
        Err(_) => return Some(name.to_vec()),
    };
    let mut prompt = name.to_vec();
    prompt.extend_from_slice(b" (Enter/./(new name))? ");
    let _ = t.write_all(&prompt);
    let _ = t.flush();

    // fgets(buff, 1024, t)
    let mut buff: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    while buff.len() < 1023 {
        match t.read(&mut byte) {
            Ok(1) => {
                buff.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            _ => break,
        }
    }
    drop(t);
    if buff.is_empty() {
        // End-of-file is a blank line.
        return None;
    }
    // C string semantics: an embedded NUL ends the line.
    if let Some(z) = buff.iter().position(|&b| b == 0) {
        buff.truncate(z);
    }

    let mut p = 0;
    while p < buff.len() && (buff[p] == b' ' || buff[p] == b'\t') {
        p += 1;
    }
    if p >= buff.len() || buff[p] == b'\n' {
        // Empty line.
        return None;
    }
    if buff[p] == b'.' && buff.get(p + 1) == Some(&b'\n') {
        // Single period preserves original name.
        return Some(name.to_vec());
    }
    let mut ret = buff[p..].to_vec();
    // Trim the final newline.
    if let Some(n) = ret.iter().position(|&b| b == b'\n') {
        ret.truncate(n);
    }
    Some(ret)
}

/// Lookup uname/gname from uid/gid, return the number as text if there is no match.
// C: cpio/cpio.c:1330
fn lookup_name(
    cache_var: &mut Option<NameCache>,
    lookup_fn: fn(u32) -> Option<Vec<u8>>,
    id: u32,
) -> Vec<u8> {
    let cache = cache_var.get_or_insert_with(|| NameCache {
        probes: 0,
        hits: 0,
        size: NAME_CACHE_SIZE,
        cache: vec![(0, None); NAME_CACHE_SIZE],
    });
    cache.probes += 1;

    let slot = (id as usize) % cache.size;
    if let Some(n) = &cache.cache[slot].1 {
        if cache.cache[slot].0 == id {
            cache.hits += 1;
            return n.clone();
        }
        cache.cache[slot].1 = None;
    }

    // If lookup failed, format it as a number.
    let name = lookup_fn(id).unwrap_or_else(|| format!("{}", id).into_bytes());
    cache.cache[slot] = (id, Some(name.clone()));
    name
}

// C: cpio/cpio.c:1374
fn lookup_uname(cpio: &mut Cpio, uid: u32) -> Vec<u8> {
    lookup_name(&mut cpio.uname_cache, lookup_uname_helper, uid)
}

// C: cpio/cpio.c:1381
fn lookup_uname_helper(id: u32) -> Option<Vec<u8>> {
    let (name, errno) = sys::getpwuid(id);
    if name.is_none() && errno != 0 && errno != libc::ENOENT {
        lafe_warnc!(errno, "getpwuid({}) failed", cpio_i64toa(id as i64));
    }
    name
}

// C: cpio/cpio.c:1398
fn lookup_gname(cpio: &mut Cpio, gid: u32) -> Vec<u8> {
    lookup_name(&mut cpio.gname_cache, lookup_gname_helper, gid)
}

// C: cpio/cpio.c:1405
fn lookup_gname_helper(id: u32) -> Option<Vec<u8>> {
    let (name, errno) = sys::getgrgid(id);
    if name.is_none() && errno != 0 && errno != libc::ENOENT {
        lafe_warnc!(errno, "getgrgid({}) failed", cpio_i64toa(id as i64));
    }
    name
}

/// It would be nice to just use printf() for formatting large numbers, but the
/// compatibility problems are a big headache.  Hence the C's simple utility function.
// C: cpio/cpio.c:1428
pub fn cpio_i64toa(n0: i64) -> String {
    // DEVIATION: i64::MIN prints correctly here; the C negates it (undefined behaviour).
    n0.to_string()
}

// C: cpio/cpio.c:1452
fn passphrase_callback() -> Option<String> {
    // DEVIATION: the C keeps the passphrase in a 1024 byte heap buffer (`ppbuff`) that
    // main() zeroes at exit; the owned `Vec` returned here is not scrubbed.
    libarchive_fe::passphrase::readpassphrase("Enter passphrase:", 1024).map(|v| bytes_to_str(&v))
}
