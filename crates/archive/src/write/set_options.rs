//! `archive_write_set_*option*`.
//!
//! C: libarchive/archive_write_set_options.c

use super::ArchiveWrite;
use crate::error::*;
use crate::options::*;
use crate::util::*;

fn set_format_option(
    a: &mut ArchiveWrite,
    m: Option<&str>,
    o: Option<&str>,
    v: Option<&str>,
) -> i32 {
    let fname = match a.format_module_name() {
        None => {
            return if m.is_none() {
                ARCHIVE_FAILED
            } else {
                ARCHIVE_WARN_UNKNOWN_MODULE
            }
        }
        Some(n) => n,
    };
    // If the format name didn't match, return a special code for
    // _archive_set_option[s].
    if let Some(m) = m {
        if m != fname {
            return ARCHIVE_WARN_UNKNOWN_MODULE;
        }
    }
    match a.run_format_options(o.unwrap_or(""), v) {
        None => ARCHIVE_WARN,
        Some(r) => r.code(),
    }
}

fn set_filter_option(
    a: &mut ArchiveWrite,
    m: Option<&str>,
    o: Option<&str>,
    v: Option<&str>,
) -> i32 {
    let mut rv = ARCHIVE_WARN;
    for idx in 0..a.filters_len() {
        if let Some(m) = m {
            if a.filter_name_at(idx) != m {
                continue;
            }
        }
        let r = match a.run_filter_options(idx, o.unwrap_or(""), v) {
            None => continue, // filter->options == NULL
            Some(r) => r,
        };
        if r == Status::Fatal {
            return ARCHIVE_FATAL;
        }
        if m.is_some() {
            return r.code();
        }
        if r == Status::Ok {
            rv = ARCHIVE_OK;
        }
    }
    // If the filter name didn't match, return a special code for
    // _archive_set_option[s].
    if rv == ARCHIVE_WARN && m.is_some() {
        rv = ARCHIVE_WARN_UNKNOWN_MODULE;
    }
    rv
}

fn set_option(a: &mut ArchiveWrite, m: Option<&str>, o: Option<&str>, v: Option<&str>) -> i32 {
    archive_set_either_option(a, m, o, v, set_format_option, set_filter_option)
}

impl ArchiveWrite {
    /// `archive_write_set_format_option(a, m, o, v)`.
    pub fn set_format_option(
        &mut self,
        m: Option<&str>,
        o: Option<&str>,
        v: Option<&str>,
    ) -> Status {
        archive_set_option(
            self,
            m,
            o,
            v,
            ARCHIVE_WRITE_MAGIC,
            "archive_write_set_format_option",
            set_format_option,
        )
    }

    /// `archive_write_set_filter_option(a, m, o, v)`.
    pub fn set_filter_option(
        &mut self,
        m: Option<&str>,
        o: Option<&str>,
        v: Option<&str>,
    ) -> Status {
        archive_set_option(
            self,
            m,
            o,
            v,
            ARCHIVE_WRITE_MAGIC,
            "archive_write_set_filter_option",
            set_filter_option,
        )
    }

    /// `archive_write_set_option(a, m, o, v)`.
    pub fn set_option(&mut self, m: Option<&str>, o: Option<&str>, v: Option<&str>) -> Status {
        archive_set_option(
            self,
            m,
            o,
            v,
            ARCHIVE_WRITE_MAGIC,
            "archive_write_set_option",
            set_option,
        )
    }

    /// `archive_write_set_options(a, "mod:opt=val,...")`: comma-separated options for the format and the
    /// filters, e.g. `"zip:compression=store"`, `"7zip:compression=lzma2"`, `"gzip:compression-level=9"`.
    /// The option names are libarchive's (`archive_write_set_options(3)`).
    pub fn set_options(&mut self, options: Option<&str>) -> Status {
        archive_set_options(
            self,
            options,
            ARCHIVE_WRITE_MAGIC,
            "archive_write_set_options",
            set_option,
        )
    }
}
