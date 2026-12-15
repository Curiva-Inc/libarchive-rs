//! Create (`-c`), append (`-r`) and update (`-u`) modes.
//!
//! C: tar/write.c

use crate::bsdtar::*;
use crate::sys;
use crate::util::*;
use archive::entry::link_resolver::LinkResolver;
use archive::entry::{Entry, AE_IFREG};
use archive::{ArchiveRead, ArchiveWrite, Status};
use libarchive_fe::api::*;
use libarchive_fe::err::exit;
use libarchive_fe::line_reader::LineReader;
use libarchive_fe::{lafe_errc, lafe_warnc};
use std::io::{Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;

/// What `copy_file_data_block` reads from: a read-disk object or an archive reader.
trait ReadBlock {
    fn read_block(&mut self) -> (Status, Vec<u8>, i64);
}

impl ReadBlock for ArchiveReadDisk {
    fn read_block(&mut self) -> (Status, Vec<u8>, i64) {
        let (r, d, o) = self.read_data_block();
        (r, d.to_vec(), o)
    }
}

impl ReadBlock for ArchiveRead {
    fn read_block(&mut self) -> (Status, Vec<u8>, i64) {
        let (r, d, o) = self.read_data_block();
        (r, d.to_vec(), o)
    }
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// The `filename` as the `&str` of the archive API.
// DEVIATION: lossy UTF-8 for non-UTF-8 archive names (the archive API takes `&str`).
fn fname_str(f: &Option<Vec<u8>>) -> Option<String> {
    f.as_ref().map(|f| lossy(f))
}

impl Bsdtar {
    // C: tar/write.c:136
    fn set_writer_options(&self, a: &mut ArchiveWrite) {
        if let Some(wo) = std::env::var_os(ENV_WRITER_OPTIONS) {
            // DEVIATION-free quirk: the C copies the options over the "ignore wrong module"
            // prefix (memcpy(p, ...) instead of p + module_len), so the string handed to
            // libarchive is the bare environment value.
            let p = lossy(wo.as_bytes());
            let r = a.set_options(Some(&p));
            if si(r) < si(Status::Warn) {
                lafe_errc!(1, 0, "{}", or_null(a.error_string()));
            } else {
                a.clear_error();
            }
        }
        let opts = fname_str(&self.option_options);
        if Status::Ok != a.set_options(opts.as_deref()) {
            lafe_errc!(1, 0, "{}", or_null(a.error_string()));
        }
    }

    // C: tar/write.c:166
    fn set_reader_options(&self, a: &mut ArchiveRead) {
        if let Some(ro) = std::env::var_os(ENV_READER_OPTIONS) {
            // Same prefix quirk as in set_writer_options.
            let p = lossy(ro.as_bytes());
            let r = a.set_options(Some(&p));
            if si(r) < si(Status::Warn) {
                lafe_errc!(1, 0, "{}", or_null(a.error_string()));
            } else {
                a.clear_error();
            }
        }
        if self.flags & OPTFLAG_IGNORE_ZEROS != 0
            && a.set_options(Some("read_concatenated_archives")) != Status::Ok
        {
            lafe_errc!(1, 0, "{}", or_null(a.error_string()));
        }
    }

    /// `tar_mode_c`.
    pub fn tar_mode_c(&mut self) {
        // C: tar/write.c:200
        if self.cur_arg().is_none() && self.names_from_file.is_none() {
            lafe_errc!(1, 0, "no files or directories specified");
        }

        let mut a = ArchiveWrite::new();

        // Support any format that the library supports.
        let r = if self.cset.get_format().is_none() {
            let r = archive::write::format::pax::set_format_pax_restricted(&mut a);
            self.cset.set_format(b"pax restricted");
            r
        } else {
            a.set_format_by_name(&lossy(self.cset.get_format().unwrap()))
        };
        if r != Status::Ok {
            let msg = format!(
                "Can't use format {}: {}\n",
                lossy(self.cset.get_format().unwrap()),
                or_null(a.error_string())
            );
            out_write(Stream::Stderr, msg.as_bytes());
            crate::usage();
        }

        a.set_bytes_per_block(self.bytes_per_block);
        a.set_bytes_in_last_block(self.bytes_in_last_block);

        let mut filter_name = Vec::new();
        let r = self.cset.write_add_filters(&mut a, &mut filter_name);
        if r < si(Status::Warn) {
            lafe_errc!(
                1,
                0,
                "Unsupported compression option --{}",
                lossy(&filter_name)
            );
        }

        self.set_writer_options(&mut a);
        let r = match &self.passphrase {
            Some(p) => a.set_passphrase(Some(&lossy(p))),
            None => a.set_passphrase_callback(Box::new(passphrase_callback)),
        };
        if r != Status::Ok {
            lafe_errc!(1, 0, "{}", or_null(a.error_string()));
        }
        let fname = fname_str(&self.filename);
        if Status::Ok != a.open_filename(fname.as_deref()) {
            lafe_errc!(1, 0, "{}", or_null(a.error_string()));
        }
        self.write_archive(a);
    }

    /// Same as 'c', except we only support tar or empty formats in uncompressed files on disk.
    // C: tar/write.c:258
    pub fn tar_mode_r(&mut self) {
        // Sanity-test some arguments and the file.
        self.test_for_append();

        let mut format = ARCHIVE_FORMAT_TAR_PAX_RESTRICTED;

        let fname = self.filename.clone().unwrap();
        let fname_s = lossy(&fname);
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode_0666()
            .open(std::ffi::OsStr::from_bytes(&fname))
        {
            Ok(f) => f,
            Err(e) => lafe_errc!(1, e.raw_os_error().unwrap_or(0), "Cannot open {}", fname_s),
        };
        self.fd = Some(file);

        let mut a = ArchiveRead::new();
        a.support_filter_all();
        archive::read::format::empty::support(&mut a);
        archive::read::format::tar::support(&mut a);
        archive::read::format::tar::support_gnutar(&mut a);
        self.set_reader_options(&mut a);
        let r = a.open_fd(self.fd.as_ref().unwrap().try_clone().expect("dup"), 10240);
        if r != Status::Ok {
            lafe_errc!(
                1,
                a.errno(),
                "Can't read archive {}: {}",
                fname_s,
                or_null(a.error_string())
            );
        }
        let mut entry = Entry::new();
        while Status::Ok == a.next_header2(&mut entry) {
            if a.filter_code(0) != ARCHIVE_FILTER_NONE {
                a.free();
                self.fd = None;
                lafe_errc!(1, 0, "Cannot append to compressed archive.");
            }
            // Keep going until we hit end-of-archive
            format = a.format();
        }

        let end_offset = a.header_position();
        a.free();

        // Re-open archive for writing
        let mut a = ArchiveWrite::new();
        // Set the format to be used for writing.  To allow people to extend empty files, we
        // need to allow them to specify the format, which opens the possibility that they will
        // specify a format that doesn't match the existing format.  Hence, the following bit
        // of arcane ugliness.
        if let Some(cf) = self.cset.get_format() {
            // If the user requested a format, use that, but ...
            a.set_format_by_name(&lossy(cf));
            // ... complain if it's not compatible.
            format &= ARCHIVE_FORMAT_BASE_MASK;
            if format != (a.format() & ARCHIVE_FORMAT_BASE_MASK) && format != ARCHIVE_FORMAT_EMPTY {
                lafe_errc!(
                    1,
                    0,
                    "Format {} is incompatible with the archive {}.",
                    lossy(cf),
                    fname_s
                );
            }
        } else {
            // Just preserve the current format, with a little care for formats that libarchive
            // can't write.
            if format == ARCHIVE_FORMAT_EMPTY {
                format = ARCHIVE_FORMAT_TAR_PAX_RESTRICTED;
            }
            a.set_format_by_code(format);
        }
        self.seek_to_end(end_offset);
        self.set_writer_options(&mut a);
        if Status::Ok != a.open_fd(self.fd.as_ref().unwrap().try_clone().expect("dup")) {
            lafe_errc!(1, 0, "{}", or_null(a.error_string()));
        }

        self.write_archive(a); // XXX check return val XXX

        self.fd = None;
    }

    // C: tar/write.c:327 (the lseek + error)
    fn seek_to_end(&mut self, end_offset: i64) {
        let r = if end_offset < 0 {
            Err(libc::EINVAL)
        } else {
            self.fd
                .as_mut()
                .unwrap()
                .seek(SeekFrom::Start(end_offset as u64))
                .map(|_| ())
                .map_err(|e| e.raw_os_error().unwrap_or(0))
        };
        if let Err(e) = r {
            lafe_errc!(1, e, "Could not seek to archive end");
        }
    }

    /// `tar_mode_u`.
    pub fn tar_mode_u(&mut self) {
        // C: tar/write.c:340
        let mut format = ARCHIVE_FORMAT_TAR_PAX_RESTRICTED;

        // Sanity-test some arguments and the file.
        self.test_for_append();

        let fname = self.filename.clone().unwrap();
        let fname_s = lossy(&fname);
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(std::ffi::OsStr::from_bytes(&fname))
        {
            Ok(f) => f,
            Err(e) => lafe_errc!(1, e.raw_os_error().unwrap_or(0), "Cannot open {}", fname_s),
        };
        self.fd = Some(file);

        let mut a = ArchiveRead::new();
        a.support_filter_all();
        archive::read::format::tar::support(&mut a);
        archive::read::format::tar::support_gnutar(&mut a);
        self.set_reader_options(&mut a);
        if a.open_fd(
            self.fd.as_ref().unwrap().try_clone().expect("dup"),
            self.bytes_per_block as usize,
        ) != Status::Ok
        {
            lafe_errc!(
                1,
                0,
                "Can't open {}: {}",
                fname_s,
                or_null(a.error_string())
            );
        }

        // Build a list of all entries and their recorded mod times.
        let mut entry = Entry::new();
        while Status::Ok == a.next_header2(&mut entry) {
            if a.filter_code(0) != ARCHIVE_FILTER_NONE {
                a.free();
                self.fd = None;
                lafe_errc!(1, 0, "Cannot append to compressed archive.");
            }
            if self.matching.borrow_mut().exclude_entry(
                ARCHIVE_MATCH_MTIME | ARCHIVE_MATCH_OLDER | ARCHIVE_MATCH_EQUAL,
                Some(&entry),
            ) != Status::Ok
            {
                lafe_errc!(1, 0, "Error : {}", match_err(&self.matching));
            }
            // Record the last format determination we see
            format = a.format();
            // Keep going until we hit end-of-archive
        }

        let end_offset = a.header_position();
        a.free();

        // Re-open archive for writing.
        let mut a = ArchiveWrite::new();
        // Set format to same one auto-detected above.
        a.set_format_by_code(format);
        a.set_bytes_per_block(self.bytes_per_block);
        a.set_bytes_in_last_block(self.bytes_in_last_block);

        self.seek_to_end(end_offset);
        self.set_writer_options(&mut a);
        if Status::Ok != a.open_fd(self.fd.as_ref().unwrap().try_clone().expect("dup")) {
            lafe_errc!(1, 0, "{}", or_null(a.error_string()));
        }

        self.write_archive(a);

        self.fd = None;
    }

    /// `archive_errno(disk)` and `archive_error_string(disk)` ("(null)" when unset).
    fn disk_err(&mut self) -> (i32, String) {
        let d = &self.disk().archive;
        (d.errno(), or_null(d.error_string()).to_string())
    }

    /// What the excluded / metadata-filter callbacks of the C do for one entry returned by
    /// the walker: returns true when the entry is to be archived.
    // C: tar/write.c:817 (excluded_callback), :831 (metadata_filter)
    fn filter_disk_entry(&mut self, entry: &Entry) -> bool {
        let excluded = {
            let mut m = self.matching.borrow_mut();
            m.path_excluded(Some(entry)) != 0
                || m.time_excluded(Some(entry)) != 0
                || m.owner_excluded(Some(entry)) != 0
        };
        let flags = self.flags;
        let name = entry.pathname().unwrap_or(b"").to_vec();
        if excluded {
            // excluded_callback
            if flags & OPTFLAG_NO_SUBDIRS != 0 || self.disk().can_descend() == 0 {
                return false;
            }
            if flags & OPTFLAG_INTERACTIVE != 0 && !yes(&cat(&[b"add '", &name, b"'"])) {
                return false;
            }
            self.disk().descend();
            return false;
        }
        // metadata_filter: if the user vetoes this file/directory, skip it.
        if flags & OPTFLAG_INTERACTIVE != 0 && !yes(&cat(&[b"add '", &name, b"'"])) {
            return false;
        }
        // Note: if user vetoes, we won't descend.
        if flags & OPTFLAG_NO_SUBDIRS == 0 && self.disk().can_descend() != 0 {
            self.disk().descend();
        }
        true
    }

    fn disk(&mut self) -> &mut ArchiveReadDisk {
        self.diskreader.as_mut().expect("read_disk object")
    }

    /// Write user-specified files/dirs to opened archive.
    // C: tar/write.c:430
    fn write_archive(&mut self, mut a: ArchiveWrite) {
        let mut resolver = LinkResolver::new();
        resolver.set_strategy(a.format());
        self.resolver = Some(resolver);

        // Create a read_disk object.
        let mut disk = ArchiveReadDisk::new();
        // Tell the read_disk how handle symlink.
        match self.symlink_mode {
            b'H' => {
                disk.set_symlink_hybrid();
            }
            b'L' => {
                disk.set_symlink_logical();
            }
            _ => {
                disk.set_symlink_physical();
            }
        }
        // Register entry filters.
        // DEVIATION: the real read-disk callbacks cannot call `descend` (they get `&Archive`),
        // so `set_matching` / `set_metadata_filter_callback` are not used; write_hierarchy()
        // applies the same checks to every entry the walker returns (see `filter_disk_entry`).
        // Set the behavior of archive_read_disk.
        disk.set_behavior(self.readdisk_flags);
        disk.set_standard_lookup();
        self.diskreader = Some(disk);

        if self.names_from_file.is_some() {
            self.archive_names_from_file(&mut a);
        }

        let mut cleanup_only = false;
        while let Some(arg) = self.cur_arg().map(|x| x.to_vec()) {
            let mut arg: &[u8] = &arg;
            if arg.len() >= 2 && arg[0] == b'-' && arg[1] == b'C' {
                arg = &arg[2..];
                let owned;
                if arg.is_empty() {
                    self.go.argv_pos += 1;
                    match self.cur_arg() {
                        None => {
                            lafe_warnc!(0, "{}", "Missing argument for -C");
                            self.return_value = 1;
                            cleanup_only = true;
                            break;
                        }
                        Some(x) => {
                            owned = x.to_vec();
                            arg = &owned;
                        }
                    }
                    if arg.is_empty() {
                        lafe_warnc!(0, "Meaningless argument for -C: ''");
                        self.return_value = 1;
                        cleanup_only = true;
                        break;
                    }
                }
                self.set_chdir(arg);
            } else {
                if arg.first() != Some(&b'/') {
                    self.do_chdir(); // Handle a deferred -C
                }
                if arg.first() == Some(&b'@') {
                    if self.append_archive_filename(&mut a, &arg[1..]) != 0 {
                        break;
                    }
                } else {
                    self.write_hierarchy(&mut a, arg);
                }
            }
            self.go.argv_pos += 1;
        }

        if !cleanup_only {
            let mut entry: Option<Entry> = None;
            let mut sparse_entry: Option<Entry> = None;
            self.resolver
                .as_mut()
                .unwrap()
                .linkify(&mut entry, &mut sparse_entry);
            while let Some(en) = entry.take() {
                // This tricky code here is to correctly read the contents of the entry because
                // the disk reader bsdtar->diskreader is pointing at does not have any
                // information about the entry by this time and using archive_read_data_block()
                // with the disk reader consequently must fail. And we have to re-open the entry
                // to read the contents.
                // TODO (C): Work with -C option as well.
                let src = lossy(en.sourcepath().unwrap_or(b""));
                let r = self.disk().open(src.as_bytes());
                if r != Status::Ok {
                    let (e, s) = self.disk_err();
                    lafe_warnc!(e, "{}", s);
                    self.return_value = 1;
                } else {
                    // Invoke archive_read_next_header2() to work archive_read_data_block(),
                    // which is called via write_file(), without failure.
                    let mut entry2 = Entry::new();
                    let r = self.disk().next_header2(&mut entry2);
                    if r != Status::Ok {
                        let (e, s) = self.disk_err();
                        lafe_warnc!(e, "{}", s);
                        if r == Status::Fatal {
                            self.return_value = 1;
                        }
                        self.disk().close();
                    } else {
                        let mut en = en;
                        self.write_file(&mut a, &mut en);
                        self.disk().close();
                    }
                }
                self.resolver
                    .as_mut()
                    .unwrap()
                    .linkify(&mut entry, &mut sparse_entry);
            }

            if si(a.close()) != 0 {
                lafe_warnc!(0, "{}", or_null(a.error_string()));
                self.return_value = 1;
            }
        }

        // cleanup:
        self.resolver = None;
        self.diskreader = None;

        if self.flags & OPTFLAG_TOTALS != 0 {
            let s = format!("Total bytes written: {}\n", tar_i64toa(a.filter_bytes(-1)));
            out_write(Stream::Stderr, s.as_bytes());
        }

        a.free();
    }

    /// Archive names specified in file.
    ///
    /// Unless --null was specified, a line containing exactly "-C" will cause the next line to
    /// be a directory to pass to chdir().  If --null is specified, then a line "-C" is just
    /// another filename.
    // C: tar/write.c:598
    fn archive_names_from_file(&mut self, a: &mut ArchiveWrite) {
        self.next_line_is_dir = false;

        let nf = lossy(self.names_from_file.as_ref().unwrap());
        let mut lr = LineReader::new(&nf, self.flags & OPTFLAG_NULL != 0);
        while let Some(line) = lr.next_line() {
            if self.next_line_is_dir {
                if !line.is_empty() {
                    self.set_chdir(&line);
                } else {
                    lafe_warnc!(0, "Meaningless argument for -C: ''");
                    self.return_value = 1;
                }
                self.next_line_is_dir = false;
            } else if self.flags & OPTFLAG_NULL == 0 && line == b"-C" {
                self.next_line_is_dir = true;
            } else {
                if line.first() != Some(&b'/') {
                    self.do_chdir(); // Handle a deferred -C
                }
                self.write_hierarchy(a, &line);
            }
        }
        if self.next_line_is_dir {
            // DEVIATION: the C passes the stale `errno` here; no error code is printed.
            lafe_errc!(
                1,
                0,
                "Unexpected end of filename list; directory expected after -C"
            );
        }
    }

    /// Copy from specified archive to current archive.  Returns non-zero for write errors
    /// (which force us to terminate the entire archiving operation).  If there are errors
    /// reading the input archive, we set return_value but return zero, so the overall archiving
    /// operation will complete and return non-zero.
    // C: tar/write.c:640
    fn append_archive_filename(&mut self, a: &mut ArchiveWrite, raw_filename: &[u8]) -> i32 {
        // Library uses NULL for stdio.
        let filename = if raw_filename == b"-" {
            None
        } else {
            Some(lossy(raw_filename))
        };

        let mut ina = ArchiveRead::new();
        ina.support_format_all();
        ina.support_filter_all();
        self.set_reader_options(&mut ina);
        ina.set_options(Some("mtree:checkfs"));
        let rc = if let Some(p) = &self.passphrase {
            // The C calls archive_read_add_passphrase() on the *write* archive `a`, which
            // fails the magic check.
            let _ = p;
            archive::check_magic::archive_check_magic(
                &mut *a,
                ARCHIVE_READ_MAGIC,
                ARCHIVE_STATE_NEW,
                "archive_read_add_passphrase",
            )
        } else {
            ina.set_passphrase_callback(Box::new(passphrase_callback))
        };
        if rc != Status::Ok {
            lafe_errc!(1, 0, "{}", or_null(a.error_string()));
        }
        if si(ina.open_filename(filename.as_deref(), self.bytes_per_block as usize)) != 0 {
            lafe_warnc!(0, "{}", or_null(ina.error_string()));
            self.return_value = 1;
            return 0;
        }

        let rc = self.append_archive(a, &mut ina);

        if rc != 0 {
            lafe_warnc!(
                0,
                "Error reading archive {}: {}",
                lossy(raw_filename),
                or_null(ina.error_string())
            );
            self.return_value = 1;
        }
        ina.free();

        rc
    }

    // C: tar/write.c:679
    fn append_archive(&mut self, a: &mut ArchiveWrite, ina: &mut ArchiveRead) -> i32 {
        let mut e;
        loop {
            let mut in_entry = Entry::new();
            e = ina.next_header2(&mut in_entry);
            if e != Status::Ok {
                break;
            }
            if self.matching.borrow_mut().excluded(Some(&in_entry)) != 0 {
                continue;
            }
            if self.edit_pathname(&mut in_entry) != 0 {
                continue;
            }
            if self.flags & OPTFLAG_INTERACTIVE != 0
                && !yes(&cat(&[b"copy '", in_entry.pathname().unwrap_or(b""), b"'"]))
            {
                continue;
            }
            self.edit_mtime(&mut in_entry);
            if self.verbose > 1 {
                safe_fprintf(Stream::Stderr, b"a ");
                self.list_item_verbose(Stream::Stderr, &in_entry);
            } else if self.verbose > 0 {
                safe_fprintf(
                    Stream::Stderr,
                    &cat(&[b"a ", in_entry.pathname().unwrap_or(b"")]),
                );
            }
            if sys::need_report() {
                report_write(self.verbose, a, &in_entry, 0);
            }

            let e2 = a.write_header(&mut in_entry);
            if e2 != Status::Ok {
                if self.verbose == 0 {
                    lafe_warnc!(
                        0,
                        "{}: {}",
                        lossy(in_entry.pathname().unwrap_or(b"")),
                        or_null(a.error_string())
                    );
                } else {
                    let s = format!(": {}", or_null(a.error_string()));
                    out_write(Stream::Stderr, s.as_bytes());
                }
            }
            if e2 == Status::Fatal {
                exit(1);
            }

            if si(e2) >= si(Status::Warn) {
                if in_entry.size() == 0 {
                    ina.data_skip();
                } else if copy_file_data_block(
                    self.verbose,
                    self.bytes_per_block,
                    a,
                    ina,
                    &in_entry,
                ) != 0
                {
                    exit(1);
                }
            }

            if self.verbose != 0 {
                out_write(Stream::Stderr, b"\n");
            }
        }

        if e == Status::Eof {
            0
        } else {
            si(e)
        }
    }

    /// Add the file or dir hierarchy named by 'path' to the archive
    // C: tar/write.c:837
    fn write_hierarchy(&mut self, a: &mut ArchiveWrite, path: &[u8]) {
        let r = self.disk().open(path);
        if r != Status::Ok {
            let (e, s) = self.disk_err();
            lafe_warnc!(e, "{}", s);
            self.return_value = 1;
            return;
        }

        loop {
            let mut entry = Entry::new();
            let r = self.disk().next_header2(&mut entry);
            if r == Status::Eof {
                break;
            } else if r != Status::Ok {
                let (e, s) = self.disk_err();
                lafe_warnc!(e, "{}", s);
                if r == Status::Fatal || r == Status::Failed {
                    self.return_value = 1;
                    self.disk().close();
                    return;
                } else if si(r) < si(Status::Warn) {
                    continue;
                }
            }

            if !self.filter_disk_entry(&entry) {
                continue;
            }

            if self.uid >= 0 {
                entry.set_uid(self.uid as i64);
                if self.uname.is_none() {
                    let uid = self.uid as i64;
                    let un = self.disk().uname(uid);
                    entry.set_uname(un.as_deref());
                }
            }
            if self.gid >= 0 {
                entry.set_gid(self.gid as i64);
                if self.gname.is_none() {
                    let gid = self.gid as i64;
                    let gn = self.disk().gname(gid);
                    entry.set_gname(gn.as_deref());
                }
            }
            if let Some(u) = &self.uname {
                entry.set_uname(u.as_slice());
            }
            if let Some(g) = &self.gname {
                entry.set_gname(g.as_slice());
            }

            // Rewrite the pathname to be archived.  If rewrite fails, skip the entry.
            if self.edit_pathname(&mut entry) != 0 {
                continue;
            }

            // Rewrite the mtime.
            self.edit_mtime(&mut entry);

            // Display entry as we process it.
            if self.verbose > 1 {
                safe_fprintf(Stream::Stderr, b"a ");
                self.list_item_verbose(Stream::Stderr, &entry);
            } else if self.verbose > 0 {
                // This format is required by SUSv2.
                safe_fprintf(
                    Stream::Stderr,
                    &cat(&[b"a ", entry.pathname().unwrap_or(b"")]),
                );
            }

            // Non-regular files get archived with zero size.
            if entry.filetype() != AE_IFREG {
                entry.set_size(0);
            }

            let mut e = Some(entry);
            let mut spare: Option<Entry> = None;
            self.resolver.as_mut().unwrap().linkify(&mut e, &mut spare);

            while let Some(mut en) = e.take() {
                self.write_file(a, &mut en);
                e = spare.take();
            }

            if self.verbose != 0 {
                out_write(Stream::Stderr, b"\n");
            }
        }
        self.disk().close();
    }

    /// Write a single file (or directory or other filesystem object) to the archive.
    // C: tar/write.c:947
    fn write_file(&mut self, a: &mut ArchiveWrite, entry: &mut Entry) {
        self.write_entry(a, entry);
    }

    /// Write a single entry to the archive.
    // C: tar/write.c:958
    fn write_entry(&mut self, a: &mut ArchiveWrite, entry: &mut Entry) {
        let e = a.write_header(entry);
        if e != Status::Ok {
            if self.verbose > 1 {
                safe_fprintf(Stream::Stderr, b"a ");
                self.list_item_verbose(Stream::Stderr, entry);
                lafe_warnc!(0, ": {}", or_null(a.error_string()));
            } else {
                lafe_warnc!(
                    0,
                    "{}: {}",
                    lossy(entry.pathname().unwrap_or(b"")),
                    or_null(a.error_string())
                );
            }
        }

        if e == Status::Fatal {
            exit(1);
        }

        // If we opened a file earlier, write it out now.  Note that the format handler might
        // have reset the size field to zero to inform us that the archive body won't get
        // stored.  In that case, just skip the write.
        if si(e) >= si(Status::Warn) && entry.size() > 0 {
            let (verbose, bpb) = (self.verbose, self.bytes_per_block);
            if copy_file_data_block(
                verbose,
                bpb,
                a,
                self.diskreader.as_mut().expect("read_disk object"),
                entry,
            ) != 0
            {
                exit(1);
            }
        }
    }

    // C: tar/write.c:1049
    fn test_for_append(&self) {
        if self.cur_arg().is_none() && self.names_from_file.is_none() {
            lafe_errc!(1, 0, "no files or directories specified");
        }
        let fname = match &self.filename {
            None => lafe_errc!(1, 0, "Cannot append to stdout."),
            Some(f) => f,
        };

        let md = match std::fs::metadata(std::ffi::OsStr::from_bytes(fname)) {
            Err(_) => return,
            Ok(m) => m,
        };

        use std::os::unix::fs::FileTypeExt;
        let ft = md.file_type();
        if !ft.is_file() && !ft.is_block_device() {
            lafe_errc!(
                1,
                0,
                "Cannot append to {}: not a regular file.",
                lossy(fname)
            );
        }
    }
}

/// Helper function to copy file to archive.
// C: tar/write.c:735
fn copy_file_data_block(
    verbose: i32,
    bytes_per_block: i32,
    a: &mut ArchiveWrite,
    in_a: &mut dyn ReadBlock,
    entry: &Entry,
) -> i32 {
    let mut progress: i64 = 0;
    let mut zeros: Vec<u8> = Vec::new();
    // Same copy-buffer size as write_archive() computes in the C (C: tar/write.c:433).
    let mut buff_size: usize = 64 * 1024;
    while buff_size < bytes_per_block as usize {
        buff_size *= 2;
    }
    // Try to compensate for space we'll lose to alignment.
    buff_size += 16 * 1024;

    let r = loop {
        let (r, buff, offset) = in_a.read_block();
        if r != Status::Ok {
            break r;
        }
        if sys::need_report() {
            report_write(verbose, a, entry, progress);
        }

        if offset > progress {
            let mut sparse = offset - progress;
            if zeros.is_empty() {
                zeros = vec![0u8; buff_size];
            }

            while sparse > 0 {
                let ns = if sparse > buff_size as i64 {
                    buff_size
                } else {
                    sparse as usize
                };
                let bytes_written = a.write_data(&zeros[..ns]);
                if bytes_written < 0 {
                    // Write failed; this is bad
                    lafe_warnc!(0, "{}", or_null(a.error_string()));
                    return -1;
                }
                if (bytes_written as usize) < ns {
                    // Write was truncated; warn but continue.
                    lafe_warnc!(
                        0,
                        "{}: Truncated write; file may have grown while being archived.",
                        lossy(entry.pathname().unwrap_or(b""))
                    );
                    return 0;
                }
                progress += bytes_written as i64;
                sparse -= bytes_written as i64;
            }
        }

        let bytes_written = a.write_data(&buff);
        if bytes_written < 0 {
            // Write failed; this is bad
            lafe_warnc!(0, "{}", or_null(a.error_string()));
            return -1;
        }
        if (bytes_written as usize) < buff.len() {
            // Write was truncated; warn but continue.
            lafe_warnc!(
                0,
                "{}: Truncated write; file may have grown while being archived.",
                lossy(entry.pathname().unwrap_or(b""))
            );
            return 0;
        }
        progress += bytes_written as i64;
    };
    if si(r) < si(Status::Warn) {
        lafe_warnc!(a.errno(), "{}", or_null(a.error_string()));
        return -1;
    }
    0
}

// C: tar/write.c:1006
fn report_write(verbose: i32, a: &ArchiveWrite, entry: &Entry, progress: i64) {
    if verbose != 0 {
        out_write(Stream::Stderr, b"\n");
    }
    let comp = a.filter_bytes(-1) as u64;
    let uncomp = a.filter_bytes(0) as u64;
    let s = format!("In: {} files, {} bytes;", a.file_count(), uncomp);
    out_write(Stream::Stderr, s.as_bytes());
    let compression = if comp >= uncomp {
        0
    } else {
        ((uncomp - comp) * 100 / uncomp) as i32
    };
    let s = format!(" Out: {} bytes, compression {}%\n", comp, compression);
    out_write(Stream::Stderr, s.as_bytes());
    // Can't have two calls to tar_i64toa() pending, so split the output.
    safe_fprintf(
        Stream::Stderr,
        &cat(&[
            b"Current: ",
            entry.pathname().unwrap_or(b""),
            format!(" ({}", progress).as_bytes(),
        ]),
    );
    out_write(
        Stream::Stderr,
        format!("/{} bytes)\n", entry.size()).as_bytes(),
    );
}

/// `OpenOptions::mode(0o666)` without importing the extension trait at every call site.
trait Mode0666 {
    fn mode_0666(&mut self) -> &mut Self;
}

impl Mode0666 for std::fs::OpenOptions {
    fn mode_0666(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.mode(0o666)
    }
}
