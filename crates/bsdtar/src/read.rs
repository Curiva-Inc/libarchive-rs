//! List (`-t`) and extract (`-x`) modes.
//!
//! C: tar/read.c

use crate::bsdtar::*;
use crate::sys;
use crate::util::*;
use archive::entry::Entry;
use archive::{ArchiveRead, Status};
use libarchive_fe::api::*;
use libarchive_fe::{lafe_errc, lafe_warnc};
use std::cell::RefCell;
use std::os::fd::AsFd;
use std::rc::Rc;

/// `struct progress_data`.  The archive callbacks of the Rust API cannot reach the reader, so
/// the extract loop refreshes this snapshot before every entry.
// DEVIATION: the C `progress_func` queries the reader (`archive_filter_bytes`,
// `archive_file_count`) when SIGUSR1 arrives; here the values are those recorded before the
// current entry started.
#[derive(Default)]
struct ProgressData {
    verbose: i32,
    have_archive: bool,
    comp: u64,
    uncomp: u64,
    file_count: i32,
    entry: Option<(Vec<u8>, i64)>,
}

impl Bsdtar {
    /// `tar_mode_t`.
    pub fn tar_mode_t(&mut self) {
        // C: tar/read.c:62
        self.read_archive(b't', None);
        if self.unmatched_inclusions_warn("Not found in archive") != 0 {
            self.return_value = 1;
        }
    }

    /// `tar_mode_x`.
    pub fn tar_mode_x(&mut self) {
        // C: tar/read.c:72
        let mut writer = ArchiveWriteDisk::new();
        if self.flags & OPTFLAG_NUMERIC_OWNER == 0 {
            writer.set_standard_lookup();
        }
        writer.set_options(self.extract_flags);

        self.read_archive(b'x', Some(&mut writer));

        if self.unmatched_inclusions_warn("Not found in archive") != 0 {
            self.return_value = 1;
        }
        // C: archive_write_free(writer): closes the disk writer, which applies the deferred
        // directory mode/time/ACL fixups.
        writer.free();
    }

    /// Handle 'x' and 't' modes.
    // C: tar/read.c:131
    fn read_archive(&mut self, mode: u8, mut writer: Option<&mut ArchiveWriteDisk>) {
        while let Some(arg) = self.cur_arg() {
            let arg = arg.to_vec();
            let r = self.matching.borrow_mut().include_pattern(arg.as_slice());
            if r != Status::Ok {
                lafe_errc!(
                    1,
                    0,
                    "Error inclusion pattern: {}",
                    match_err(&self.matching)
                );
            }
            self.go.argv_pos += 1;
        }

        if let Some(nf) = &self.names_from_file {
            let null = self.flags & OPTFLAG_NULL != 0;
            if self
                .matching
                .borrow_mut()
                .include_pattern_from_file(nf, null)
                != Status::Ok
            {
                lafe_errc!(
                    1,
                    0,
                    "Error inclusion pattern: {}",
                    match_err(&self.matching)
                );
            }
        }

        let mut a = ArchiveRead::new();
        if self.cset.read_support_filter_program(&mut a) == 0 {
            a.support_filter_all();
        }
        a.support_format_all();

        if let Some(ro) = std::env::var_os(ENV_READER_OPTIONS) {
            use std::os::unix::ffi::OsStrExt;
            // Set default read options.  Prepend magic code to ignore options for a format or
            // modules which are not added to the archive read object.
            let p = format!(
                "{}{}",
                IGNORE_WRONG_MODULE_NAME,
                String::from_utf8_lossy(ro.as_bytes())
            );
            let r = a.set_options(Some(&p));
            if r == Status::Fatal {
                lafe_errc!(1, 0, "{}", or_null(a.error_string()));
            } else {
                a.clear_error();
            }
        }
        let opts = self
            .option_options
            .as_ref()
            .map(|o| String::from_utf8_lossy(o).into_owned());
        if Status::Ok != a.set_options(opts.as_deref()) {
            lafe_errc!(1, 0, "{}", or_null(a.error_string()));
        }
        if self.flags & OPTFLAG_IGNORE_ZEROS != 0
            && a.set_options(Some("read_concatenated_archives")) != Status::Ok
        {
            lafe_errc!(1, 0, "{}", or_null(a.error_string()));
        }
        let r = match &self.passphrase {
            Some(p) => a.add_passphrase(Some(&String::from_utf8_lossy(p))),
            None => a.set_passphrase_callback(Box::new(passphrase_callback)),
        };
        if r != Status::Ok {
            lafe_errc!(1, 0, "{}", or_null(a.error_string()));
        }
        let fname = self
            .filename
            .as_ref()
            .map(|f| String::from_utf8_lossy(f).into_owned());
        // DEVIATION: the archive file name reaches the API as lossy UTF-8.
        if si(a.open_filename(fname.as_deref(), self.bytes_per_block as usize)) != 0 {
            lafe_errc!(1, 0, "Error opening archive: {}", or_null(a.error_string()));
        }

        self.do_chdir();

        let progress = Rc::new(RefCell::new(ProgressData {
            verbose: self.verbose,
            have_archive: true,
            ..Default::default()
        }));
        if mode == b'x' {
            // Set an extract callback so that we can handle SIGINFO.
            let pd = Rc::clone(&progress);
            a.extract_set_progress_callback(Box::new(move || progress_func(&pd.borrow())));
        }

        if mode == b'x' && self.flags & OPTFLAG_CHROOT != 0 {
            if let Err(e) = sys::chroot_dot() {
                lafe_errc!(1, e, "Can't chroot to \".\"");
            }
        }

        loop {
            // Support --fast-read option
            if self.flags & OPTFLAG_FAST_READ != 0
                && self.matching.borrow_mut().path_unmatched_inclusions() == 0
            {
                break;
            }

            let mut entry = Entry::new();
            let r = a.next_header2(&mut entry);
            progress.borrow_mut().entry =
                Some((entry.pathname().unwrap_or(b"").to_vec(), entry.size()));
            if r == Status::Eof {
                break;
            }
            if si(r) < si(Status::Ok) {
                lafe_warnc!(0, "{}", or_null(a.error_string()));
            }
            if si(r) <= si(Status::Warn) {
                self.return_value = 1;
            }
            if r == Status::Retry {
                // Retryable error: try again
                lafe_warnc!(0, "Retrying...");
                continue;
            }
            if r == Status::Fatal {
                break;
            }
            let p = entry.pathname();
            if p.is_none() || p.unwrap().is_empty() {
                lafe_warnc!(
                    0,
                    "Archive entry has empty or unreadable filename ... skipping."
                );
                self.return_value = 1;
                continue;
            }

            if self.uid >= 0 {
                entry.set_uid(self.uid as i64);
                entry.set_uname(None::<&[u8]>);
            }
            if self.gid >= 0 {
                entry.set_gid(self.gid as i64);
                entry.set_gname(None::<&[u8]>);
            }
            if let Some(u) = &self.uname {
                entry.set_uname(u.as_slice());
            }
            if let Some(g) = &self.gname {
                entry.set_gname(g.as_slice());
            }

            // Note that pattern exclusions are checked before pathname rewrites are handled.
            // This gives more control over exclusions, since rewrites always lose information.
            if self.matching.borrow_mut().excluded(Some(&entry)) != 0 {
                continue; // Excluded by a pattern test.
            }

            if mode == b't' {
                // Perversely, gtar uses -O to mean "send to stderr" when used with -t.
                let out = if self.flags & OPTFLAG_STDOUT != 0 {
                    Stream::Stderr
                } else {
                    Stream::Stdout
                };

                // TODO (C): provide some reasonable way to preview rewrites.
                if self.verbose < 2 {
                    safe_fprintf(out, entry.pathname().unwrap_or(b""));
                } else {
                    self.list_item_verbose(out, &entry);
                }
                out_flush(out);
                let r = a.data_skip();
                if r == Status::Warn {
                    out_write(out, b"\n");
                    lafe_warnc!(0, "{}", or_null(a.error_string()));
                }
                if r == Status::Retry {
                    out_write(out, b"\n");
                    lafe_warnc!(0, "{}", or_null(a.error_string()));
                }
                if r == Status::Fatal {
                    out_write(out, b"\n");
                    lafe_warnc!(0, "{}", or_null(a.error_string()));
                    self.return_value = 1;
                    break;
                }
                out_write(out, b"\n");
            } else {
                // Note: some rewrite failures prevent extraction.
                if self.edit_pathname(&mut entry) != 0 {
                    continue; // Excluded by a rewrite failure.
                }

                if self.flags & OPTFLAG_INTERACTIVE != 0
                    && !yes(&cat(&[b"extract '", entry.pathname().unwrap_or(b""), b"'"]))
                {
                    continue;
                }

                if self.verbose > 1 {
                    // GNU tar uses -tv format with -xvv
                    safe_fprintf(Stream::Stderr, b"x ");
                    self.list_item_verbose(Stream::Stderr, &entry);
                    out_flush(Stream::Stderr);
                } else if self.verbose > 0 {
                    // Format follows SUSv2, including the deferred '\n'.
                    safe_fprintf(
                        Stream::Stderr,
                        &cat(&[b"x ", entry.pathname().unwrap_or(b"")]),
                    );
                    out_flush(Stream::Stderr);
                }

                // Refresh the snapshot used by the progress callback.
                {
                    let mut pd = progress.borrow_mut();
                    pd.comp = a.filter_bytes(-1) as u64;
                    pd.uncomp = a.filter_bytes(0) as u64;
                    pd.file_count = a.file_count();
                    pd.entry = Some((entry.pathname().unwrap_or(b"").to_vec(), entry.size()));
                }

                let r = if self.flags & OPTFLAG_STDOUT != 0 {
                    match std::io::stdout()
                        .as_fd()
                        .try_clone_to_owned()
                        .map(std::fs::File::from)
                    {
                        Ok(mut f) => a.data_into_fd(&mut f),
                        Err(_) => Status::Fatal,
                    }
                } else {
                    a.extract2(&mut entry, *writer.as_mut().unwrap())
                };
                if r != Status::Ok {
                    if self.verbose == 0 {
                        safe_fprintf(Stream::Stderr, entry.pathname().unwrap_or(b""));
                    }
                    let msg = format!(": {}: {}", or_null(a.error_string()), errstr(a.errno()));
                    safe_fprintf(Stream::Stderr, msg.as_bytes());
                    if self.verbose == 0 {
                        out_write(Stream::Stderr, b"\n");
                    }
                    self.return_value = 1;
                }
                if self.verbose != 0 {
                    out_write(Stream::Stderr, b"\n");
                }
                if r == Status::Fatal {
                    break;
                }
            }
        }

        let r = a.close();
        if r != Status::Ok {
            lafe_warnc!(0, "{}", or_null(a.error_string()));
        }
        if si(r) <= si(Status::Warn) {
            self.return_value = 1;
        }

        if self.verbose > 2 {
            let s = format!(
                "Archive Format: {},  Compression: {}\n",
                or_null(a.format_name()),
                or_null(a.filter_name(0))
            );
            out_write(Stream::Stdout, s.as_bytes());
        }

        a.free();
    }

    // C: tar/read.c:385
    fn unmatched_inclusions_warn(&mut self, msg: &str) -> i32 {
        let mut m = self.matching.borrow_mut();
        loop {
            let (r, p) = m.path_unmatched_inclusions_next();
            if r != Status::Ok {
                if r == Status::Fatal {
                    lafe_errc!(1, 12, "Out of memory");
                }
                break;
            }
            lafe_warnc!(
                0,
                "{}: {}",
                String::from_utf8_lossy(&p.unwrap_or_default()),
                msg
            );
        }
        m.path_unmatched_inclusions()
    }
}

// C: tar/read.c:82
fn progress_func(pd: &ProgressData) {
    if !sys::need_report() {
        return;
    }

    if pd.verbose != 0 {
        out_write(Stream::Stderr, b"\n");
    }
    if pd.have_archive {
        let (comp, uncomp) = (pd.comp, pd.uncomp);
        let compression = if comp > uncomp {
            0
        } else {
            ((uncomp - comp) * 100).checked_div(uncomp).unwrap_or(0) as i32
        };
        let s = format!(
            "In: {} bytes, compression {}%;  Out: {} files, {} bytes\n",
            comp, compression, pd.file_count, uncomp
        );
        out_write(Stream::Stderr, s.as_bytes());
    }
    if let Some((path, size)) = &pd.entry {
        safe_fprintf(Stream::Stderr, &cat(&[b"Current: ", path]));
        out_write(Stream::Stderr, format!(" ({} bytes)\n", size).as_bytes());
    }
}
