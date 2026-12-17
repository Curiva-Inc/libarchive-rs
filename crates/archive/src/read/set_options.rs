//! `archive_read_set_*option*`.
//!
//! C: libarchive/archive_read_set_options.c

use super::ArchiveRead;
use crate::error::*;
use crate::options::*;
use crate::util::*;

fn set_format_option(
    a: &mut ArchiveRead,
    m: Option<&str>,
    o: Option<&str>,
    v: Option<&str>,
) -> i32 {
    let (o, mut rv, mut matched_modules) = (o.unwrap_or(""), ARCHIVE_WARN, 0);
    for i in 0..a.formats_len() {
        // Formats without options (or without a name) are skipped; the check
        // `options == NULL` is performed by calling `options` and seeing `None`.
        let name = a.formats[i].name;
        if let Some(m) = m {
            if name != m {
                continue;
            }
        }
        a.set_active_format(Some(i));
        let r = a.with_format(i, |f, ar| f.options(ar, o, v));
        a.set_active_format(None);
        let r = match r {
            // This format does not support options.
            None => continue,
            Some(r) => r,
        };
        if m.is_some() {
            matched_modules += 1;
        }

        if r == Status::Fatal {
            return ARCHIVE_FATAL;
        }
        if r == Status::Ok {
            rv = ARCHIVE_OK;
        }
    }
    // If the format name didn't match, return a special code for
    // _archive_set_option[s].
    if m.is_some() && matched_modules == 0 {
        return ARCHIVE_WARN_UNKNOWN_MODULE;
    }
    rv
}

fn set_filter_option(
    _a: &mut ArchiveRead,
    m: Option<&str>,
    _o: Option<&str>,
    _v: Option<&str>,
) -> i32 {
    // If the filter name didn't match, return a special code for
    // _archive_set_option[s].
    if m.is_some() {
        return ARCHIVE_WARN_UNKNOWN_MODULE;
    }
    ARCHIVE_WARN
}

fn set_option(a: &mut ArchiveRead, m: Option<&str>, o: Option<&str>, v: Option<&str>) -> i32 {
    archive_set_either_option(a, m, o, v, set_format_option, set_filter_option)
}

impl ArchiveRead {
    /// `archive_read_set_format_option(a, m, o, v)`.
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
            ARCHIVE_READ_MAGIC,
            "archive_read_set_format_option",
            set_format_option,
        )
    }

    /// `archive_read_set_filter_option(a, m, o, v)`.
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
            ARCHIVE_READ_MAGIC,
            "archive_read_set_filter_option",
            set_filter_option,
        )
    }

    /// `archive_read_set_option(a, m, o, v)`.
    pub fn set_option(&mut self, m: Option<&str>, o: Option<&str>, v: Option<&str>) -> Status {
        archive_set_option(
            self,
            m,
            o,
            v,
            ARCHIVE_READ_MAGIC,
            "archive_read_set_option",
            set_option,
        )
    }

    /// `archive_read_set_options(a, "mod:opt=val,...")`: comma-separated options for the formats and
    /// filters, e.g. `"zip:ignorecrc32"` or `"hdrcharset=CP932"`. The option names are libarchive's
    /// (`archive_read_set_options(3)`).
    pub fn set_options(&mut self, options: Option<&str>) -> Status {
        archive_set_options(
            self,
            options,
            ARCHIVE_READ_MAGIC,
            "archive_read_set_options",
            set_option,
        )
    }
}
