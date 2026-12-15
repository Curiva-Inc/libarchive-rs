//! The creation set: output format and filter chain chosen by `--format`, `-z`/`-j`/..., `-a`.
//!
//! C: tar/creation_set.c

use archive::{ArchiveRead, ArchiveWrite};

/// `struct filter_set` entry.
struct FilterSet {
    program: bool,
    filter_name: Vec<u8>,
}

/// `struct creation_set`.
#[derive(Default)]
pub struct CreationSet {
    create_format: Option<Vec<u8>>,
    filters: Vec<FilterSet>,
}

struct SuffixCode {
    suffix: &'static str,
    form: &'static str,
}

// C: tar/creation_set.c:35
fn get_suffix_code(tbl: &[SuffixCode], suffix: Option<&[u8]>) -> Option<&'static str> {
    let suffix = suffix?;
    tbl.iter()
        .find(|t| t.suffix.as_bytes() == suffix)
        .map(|t| t.form)
}

// C: tar/creation_set.c:50
fn get_filter_code(suffix: &[u8]) -> Option<&'static str> {
    /* A pair of suffix and compression/filter. */
    static FILTERS: &[SuffixCode] = &[
        SuffixCode {
            suffix: ".Z",
            form: "compress",
        },
        SuffixCode {
            suffix: ".bz2",
            form: "bzip2",
        },
        SuffixCode {
            suffix: ".gz",
            form: "gzip",
        },
        SuffixCode {
            suffix: ".grz",
            form: "grzip",
        },
        SuffixCode {
            suffix: ".lrz",
            form: "lrzip",
        },
        SuffixCode {
            suffix: ".lz",
            form: "lzip",
        },
        SuffixCode {
            suffix: ".lz4",
            form: "lz4",
        },
        SuffixCode {
            suffix: ".lzo",
            form: "lzop",
        },
        SuffixCode {
            suffix: ".lzma",
            form: "lzma",
        },
        SuffixCode {
            suffix: ".uu",
            form: "uuencode",
        },
        SuffixCode {
            suffix: ".xz",
            form: "xz",
        },
        SuffixCode {
            suffix: ".zst",
            form: "zstd",
        },
    ];
    get_suffix_code(FILTERS, Some(suffix))
}

// C: tar/creation_set.c:73
fn get_format_code(suffix: &[u8]) -> Option<&'static str> {
    /* A pair of suffix and format. */
    static FORMATS: &[SuffixCode] = &[
        SuffixCode {
            suffix: ".7z",
            form: "7zip",
        },
        SuffixCode {
            suffix: ".ar",
            form: "arbsd",
        },
        SuffixCode {
            suffix: ".cpio",
            form: "cpio",
        },
        SuffixCode {
            suffix: ".iso",
            form: "iso9660",
        },
        SuffixCode {
            suffix: ".mtree",
            form: "mtree",
        },
        SuffixCode {
            suffix: ".shar",
            form: "shar",
        },
        SuffixCode {
            suffix: ".tar",
            form: "paxr",
        },
        SuffixCode {
            suffix: ".warc",
            form: "warc",
        },
        SuffixCode {
            suffix: ".xar",
            form: "xar",
        },
        SuffixCode {
            suffix: ".zip",
            form: "zip",
        },
    ];
    get_suffix_code(FORMATS, Some(suffix))
}

// C: tar/creation_set.c:93
fn decompose_alias(suffix: &[u8]) -> Option<&'static str> {
    static ALIAS: &[SuffixCode] = &[
        SuffixCode {
            suffix: ".taz",
            form: ".tar.gz",
        },
        SuffixCode {
            suffix: ".tgz",
            form: ".tar.gz",
        },
        SuffixCode {
            suffix: ".tbz",
            form: ".tar.bz2",
        },
        SuffixCode {
            suffix: ".tbz2",
            form: ".tar.bz2",
        },
        SuffixCode {
            suffix: ".tz2",
            form: ".tar.bz2",
        },
        SuffixCode {
            suffix: ".tlz",
            form: ".tar.lzma",
        },
        SuffixCode {
            suffix: ".txz",
            form: ".tar.xz",
        },
        SuffixCode {
            suffix: ".tzo",
            form: ".tar.lzo",
        },
        SuffixCode {
            suffix: ".taZ",
            form: ".tar.Z",
        },
        SuffixCode {
            suffix: ".tZ",
            form: ".tar.Z",
        },
        SuffixCode {
            suffix: ".tzst",
            form: ".tar.zst",
        },
    ];
    get_suffix_code(ALIAS, Some(suffix))
}

impl CreationSet {
    /// `cset_new`.
    pub fn new() -> CreationSet {
        // C: tar/creation_set.c:238
        CreationSet::default()
    }

    // C: tar/creation_set.c:110
    fn add_filter_inner(&mut self, program: bool, filter: &[u8]) {
        self.filters.push(FilterSet {
            program,
            filter_name: filter.to_vec(),
        });
    }

    /// `cset_add_filter`.
    pub fn add_filter(&mut self, filter: &[u8]) {
        // C: tar/creation_set.c:130
        self.add_filter_inner(false, filter);
    }

    /// `cset_add_filter_program`.
    pub fn add_filter_program(&mut self, filter: &[u8]) {
        // C: tar/creation_set.c:136
        self.add_filter_inner(true, filter);
    }

    /// `cset_read_support_filter_program`: registers every program filter on the reader and
    /// returns how many there were.
    pub fn read_support_filter_program(&self, a: &mut ArchiveRead) -> i32 {
        // C: tar/creation_set.c:142
        let mut cnt = 0;
        for f in &self.filters {
            if f.program {
                // DEVIATION: the command is passed as lossy UTF-8 (the archive API takes &str).
                archive::read::filter::program::support(
                    a,
                    &String::from_utf8_lossy(&f.filter_name),
                );
                cnt += 1;
            }
        }
        cnt
    }

    /// `cset_write_add_filters`: returns the number of filters added, or the failing status
    /// (`< ARCHIVE_WARN`) with `filter_name` set to the offender.
    pub fn write_add_filters(&self, a: &mut ArchiveWrite, filter_name: &mut Vec<u8>) -> i32 {
        // C: tar/creation_set.c:158
        let mut cnt = 0;
        for f in &self.filters {
            let name = String::from_utf8_lossy(&f.filter_name);
            let r = if f.program {
                archive::write::filter::program::add(a, &name)
            } else {
                a.add_filter_by_name(&name)
            };
            if (r as i32) < (archive::Status::Warn as i32) {
                *filter_name = f.filter_name.clone();
                return r as i32;
            }
            cnt += 1;
        }
        cnt
    }

    /// `cset_set_format`.
    pub fn set_format(&mut self, format: &[u8]) {
        // C: tar/creation_set.c:182
        self.create_format = Some(format.to_vec());
    }

    /// `cset_get_format`.
    pub fn get_format(&self) -> Option<&[u8]> {
        // C: tar/creation_set.c:194
        self.create_format.as_deref()
    }

    /// `cset_auto_compress`: build a creation set by a file name suffix.  Returns true when the
    /// suffix produced at least one filter (the previous filters are then replaced).
    pub fn auto_compress(&mut self, filename: &[u8]) -> bool {
        // C: tar/creation_set.c:239
        let mut name: Vec<u8> = filename.to_vec();
        // Save previous filters.
        let old_filters = std::mem::take(&mut self.filters);

        loop {
            // Get the suffix.
            let p = match name.iter().rposition(|&b| b == b'.') {
                None => break,
                Some(p) => p,
            };
            // Suppose it indicates compression/filter type such as ".gz".
            if let Some(code) = get_filter_code(&name[p..]) {
                self.add_filter(code.as_bytes());
                name.truncate(p);
                continue;
            }
            // Suppose it indicates format type such as ".tar".
            if let Some(code) = get_format_code(&name[p..]) {
                self.set_format(code.as_bytes());
                break;
            }
            // Suppose it indicates alias such as ".tgz".
            let code = match decompose_alias(&name[p..]) {
                None => break,
                Some(c) => c,
            };
            // Replace the suffix.
            name.truncate(p);
            name.extend_from_slice(code.as_bytes());
        }
        if !self.filters.is_empty() {
            // Release previous filters (dropped) and reverse the filter sequence.
            self.filters.reverse();
            true
        } else {
            // Put previous filters back.
            self.filters = old_filters;
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(c: &CreationSet) -> Vec<String> {
        c.filters
            .iter()
            .map(|f| String::from_utf8_lossy(&f.filter_name).into_owned())
            .collect()
    }

    #[test]
    fn auto_compress_table() {
        let cases: &[(&str, bool, &[&str], Option<&str>)] = &[
            ("a.tar", false, &[], Some("paxr")),
            ("a.tar.gz", true, &["gzip"], Some("paxr")),
            ("a.tgz", true, &["gzip"], Some("paxr")),
            ("a.tbz2", true, &["bzip2"], Some("paxr")),
            ("a.tar.xz", true, &["xz"], Some("paxr")),
            ("a.txz", true, &["xz"], Some("paxr")),
            ("a.tlz", true, &["lzma"], Some("paxr")),
            ("a.tzst", true, &["zstd"], Some("paxr")),
            ("a.tar.Z", true, &["compress"], Some("paxr")),
            ("a.tZ", true, &["compress"], Some("paxr")),
            ("a.tzo", true, &["lzop"], Some("paxr")),
            ("a.cpio.gz", true, &["gzip"], Some("cpio")),
            ("a.tar.gz.uu", true, &["gzip", "uuencode"], Some("paxr")),
            ("a.zip", false, &[], Some("zip")),
            ("a.7z", false, &[], Some("7zip")),
            ("a.ar", false, &[], Some("arbsd")),
            ("a.iso.xz", true, &["xz"], Some("iso9660")),
            ("noext", false, &[], None),
            ("a.unknown", false, &[], None),
            ("a.gz", true, &["gzip"], None),
        ];
        for (f, ret, filters, fmt) in cases {
            let mut c = CreationSet::new();
            assert_eq!(c.auto_compress(f.as_bytes()), *ret, "{}", f);
            assert_eq!(names(&c), *filters, "{}", f);
            assert_eq!(c.get_format(), fmt.map(|s| s.as_bytes()), "{}", f);
        }
    }

    #[test]
    fn auto_compress_keeps_previous_filters_when_none_found() {
        let mut c = CreationSet::new();
        c.add_filter(b"bzip2");
        assert!(!c.auto_compress(b"a.tar"));
        assert_eq!(names(&c), vec!["bzip2"]);
        assert!(c.auto_compress(b"a.tgz"));
        assert_eq!(names(&c), vec!["gzip"]);
    }
}
