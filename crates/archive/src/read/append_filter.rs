//! Build the filter pipeline by hand instead of by bidding.
//!
//! C: libarchive/archive_read_append_filter.c

use super::{filter, ArchiveRead, ReadFilter};
use crate::error::*;
use crate::util::*;

impl ArchiveRead {
    /// `archive_read_append_filter`.
    pub fn append_filter(&mut self, code: i32) -> Status {
        let mut r2 = Status::Ok;
        let r1;
        let name: &str;
        match code {
            ARCHIVE_FILTER_NONE => {
                // No filter to add, so do nothing. NOTE: An initial "NONE" type
                // filter is always set at the end of the filter chain.
                r1 = Status::Ok;
                name = "";
            }
            ARCHIVE_FILTER_GZIP => {
                name = "gzip";
                r1 = filter::gzip::support(self);
            }
            ARCHIVE_FILTER_BZIP2 => {
                name = "bzip2";
                r1 = filter::bzip2::support(self);
            }
            ARCHIVE_FILTER_COMPRESS => {
                name = "compress (.Z)";
                r1 = filter::compress::support(self);
            }
            ARCHIVE_FILTER_PROGRAM => {
                self.set_error(
                    ARCHIVE_ERRNO_PROGRAMMER,
                    "Cannot append program filter using archive_read_append_filter",
                );
                return Status::Fatal;
            }
            ARCHIVE_FILTER_LZMA => {
                name = "lzma";
                r1 = filter::xz::support_lzma(self);
            }
            ARCHIVE_FILTER_XZ => {
                name = "xz";
                r1 = filter::xz::support(self);
            }
            ARCHIVE_FILTER_UU => {
                name = "uu";
                r1 = filter::uu::support(self);
            }
            ARCHIVE_FILTER_RPM => {
                name = "rpm";
                r1 = filter::rpm::support(self);
            }
            ARCHIVE_FILTER_LZ4 => {
                name = "lz4";
                r1 = filter::lz4::support(self);
            }
            ARCHIVE_FILTER_ZSTD => {
                name = "zstd";
                r1 = filter::zstd::support(self);
            }
            ARCHIVE_FILTER_LZIP => {
                name = "lzip";
                r1 = filter::xz::support_lzip(self);
            }
            ARCHIVE_FILTER_LZOP => {
                name = "lzop";
                r1 = filter::lzop::support(self);
            }
            ARCHIVE_FILTER_LRZIP => {
                name = "lrzip";
                r1 = filter::lrzip::support(self);
            }
            _ => {
                self.set_error(ARCHIVE_ERRNO_PROGRAMMER, "Invalid filter code specified");
                return Status::Fatal;
            }
        }

        if code != ARCHIVE_FILTER_NONE {
            let bi = match self.bidder_index_by_name(name) {
                Some(i) => i,
                None => {
                    self.set_error(
                        ARCHIVE_ERRNO_PROGRAMMER,
                        "Internal error: Unable to append filter",
                    );
                    return Status::Fatal;
                }
            };
            r2 = self.push_bidder_filter(bi);
            if r2 != Status::Ok {
                self.free_filters();
                return Status::Fatal;
            }
        }

        self.bypass_filter_bidding = true;
        if r1 < r2 {
            r1
        } else {
            r2
        }
    }

    /// `archive_read_append_filter_program`.
    pub fn append_filter_program(&mut self, cmd: &str) -> Status {
        self.append_filter_program_signature(cmd, None)
    }

    /// `archive_read_append_filter_program_signature`.
    pub fn append_filter_program_signature(
        &mut self,
        cmd: &str,
        signature: Option<&[u8]>,
    ) -> Status {
        if filter::program::support_signature(self, cmd, signature) != Status::Ok {
            return Status::Fatal;
        }
        // Program bidder name is set to the filter name after initialization:
        // find the (last registered) bidder that has no name yet.
        let mut found: Option<usize> = None;
        for i in 0..self.bidders_len() {
            if self.bidder_is_unnamed(i) {
                found = Some(i);
                break;
            }
        }
        let bi = match found {
            Some(i) => i,
            None => {
                self.set_error(
                    ARCHIVE_ERRNO_PROGRAMMER,
                    "Internal error: Unable to append program filter",
                );
                return Status::Fatal;
            }
        };
        let r = self.push_bidder_filter(bi);
        if r != Status::Ok {
            self.free_filters();
            return Status::Fatal;
        }
        let name = self.top_filter_name().to_string();
        self.bidder_set_name(bi, name.into());
        self.bypass_filter_bidding = true;
        r
    }

    pub(crate) fn top_filter_name(&self) -> &str {
        self.filters.last().map_or("", |f: &ReadFilter| &f.name)
    }
}
