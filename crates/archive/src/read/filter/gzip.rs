//! C: libarchive/archive_read_support_filter_gzip.c

use std::borrow::Cow;

use rs_zlib::{Inflater, Z_OK, Z_STREAM_END};

use crate::endian::archive_le32dec;
use crate::entry::Entry;
use crate::error::*;
use crate::read::{ArchiveRead, FilterBidder, FilterInit, FilterReader, Upstream};
use crate::util::*;

const OUT_BLOCK_SIZE: usize = 64 * 1024;

/// C: `archive_read_support_filter_gzip`
pub fn support(ar: &mut ArchiveRead) -> Status {
    if ar.register_bidder(Some("gzip"), Box::new(GzipBidder)) != Status::Ok {
        return Status::Fatal;
    }
    // Signal the extent of gzip support with the return value here.
    Status::Ok
}

const MAX_FILENAME_LENGTH: isize = 1024 * 1024;
const MAX_COMMENT_LENGTH: isize = 1024 * 1024;

/// Header information gathered by `peek_at_header` when `state` is non-NULL.
#[derive(Default)]
struct HeaderInfo {
    mtime: u32,
    name: Option<Vec<u8>>,
}

// C: libarchive/archive_read_support_filter_gzip.c:peek_at_header
/// Returns zero if the header couldn't be validated, else the number of bytes
/// in the header. `pbits` receives the count of bits verified.
fn peek_at_header(
    up: &mut Upstream<'_>,
    pbits: Option<&mut i32>,
    mut state: Option<&mut HeaderInfo>,
) -> isize {
    let mut bits = 0;

    // Start by looking at the first ten bytes of the header, which is all
    // fixed layout.
    let mut len: isize = 10;
    let a = up.ahead(len as usize);
    let (mut p, mut avail) = (a.data, a.avail);
    let pp = match p {
        Some(pp) if avail != 0 => pp,
        _ => return 0,
    };
    // We only support deflation- third byte must be 0x08.
    if pp[..3] != [0x1F, 0x8B, 0x08] {
        return 0;
    }
    bits += 24;
    if (pp[3] & 0xE0) != 0 {
        // No reserved flags set.
        return 0;
    }
    bits += 3;
    let header_flags = pp[3];
    // Bytes 4-7 are mod time in little endian.
    if let Some(st) = state.as_deref_mut() {
        st.mtime = archive_le32dec(&pp[4..8]);
    }
    // Byte 8 is deflate flags. Byte 9 is OS.

    // Optional extra data: 2 byte length plus variable body.
    if header_flags & 4 != 0 {
        let a = up.ahead((len + 2) as usize);
        avail = a.avail;
        p = a.data;
        let pp = match p {
            Some(pp) => pp,
            None => return 0,
        };
        len += ((pp[len as usize + 1] as isize) << 8) | pp[len as usize] as isize;
        len += 2;
    }

    // Null-terminated optional filename.
    if header_flags & 8 != 0 {
        let file_start = len;
        loop {
            len += 1;
            if avail < len {
                if avail > MAX_FILENAME_LENGTH {
                    return 0;
                }
                let a = up.ahead(len as usize);
                avail = a.avail;
                p = a.data;
            }
            let pp = match p {
                Some(pp) => pp,
                None => return 0,
            };
            if pp[len as usize - 1] == 0 {
                break;
            }
        }
        if let Some(st) = state.as_deref_mut() {
            // Reset the name in case of repeat header reads.
            let pp = p.unwrap();
            let fs = file_start as usize;
            let end = fs + pp[fs..].iter().position(|&c| c == 0).unwrap_or(0);
            st.name = Some(pp[fs..end].to_vec());
        }
    }

    // Null-terminated optional comment.
    if header_flags & 16 != 0 {
        loop {
            len += 1;
            if avail < len {
                if avail > MAX_COMMENT_LENGTH {
                    return 0;
                }
                let a = up.ahead(len as usize);
                avail = a.avail;
                p = a.data;
            }
            let pp = match p {
                Some(pp) => pp,
                None => return 0,
            };
            if pp[len as usize - 1] == 0 {
                break;
            }
        }
    }

    // Optional header CRC
    if header_flags & 2 != 0 {
        let a = up.ahead((len + 2) as usize);
        if a.data.is_none() {
            return 0;
        }
        len += 2;
    }

    if let Some(pb) = pbits {
        *pb = bits;
    }
    len
}

struct GzipBidder;

impl FilterBidder for GzipBidder {
    // C: gzip_bidder_bid
    /// Bidder just verifies the header and returns the number of verified bits.
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32 {
        let mut bits_checked = 0;
        if peek_at_header(up, Some(&mut bits_checked), None) != 0 {
            return bits_checked;
        }
        0
    }

    // C: gzip_bidder_init
    fn init(&mut self, _up: &mut Upstream<'_>) -> Result<FilterInit, Status> {
        Ok(FilterInit {
            reader: Box::new(GzipFilter {
                inflater: None,
                in_stream: false,
                out_block: vec![0u8; OUT_BLOCK_SIZE],
                hdr: HeaderInfo::default(),
                eof: false,
            }),
            name: Cow::Borrowed("gzip"),
            code: ARCHIVE_FILTER_GZIP,
        })
    }
}

struct GzipFilter {
    inflater: Option<Inflater>,
    in_stream: bool,
    out_block: Vec<u8>,
    hdr: HeaderInfo,
    /// True = found end of compressed data.
    eof: bool,
}

impl GzipFilter {
    // C: consume_header
    fn consume_header(&mut self, up: &mut Upstream<'_>) -> Status {
        // If this is a real header, consume it.
        let len = peek_at_header(up, None, Some(&mut self.hdr));
        if len == 0 {
            return Status::Eof;
        }
        up.consume(len as i64);

        // Initialize compression library (no zlib header check).
        match Inflater::new(-15) {
            Ok(i) => {
                self.inflater = Some(i);
                self.in_stream = true;
                Status::Ok
            }
            Err(ret) => {
                let (errno, msg) = match ret {
                    rs_zlib::Z_STREAM_ERROR => (
                        ARCHIVE_ERRNO_MISC,
                        "Internal error initializing compression library: invalid setup parameter"
                            .to_string(),
                    ),
                    rs_zlib::Z_MEM_ERROR => (
                        ENOMEM,
                        "Internal error initializing compression library: out of memory"
                            .to_string(),
                    ),
                    rs_zlib::Z_VERSION_ERROR => (
                        ARCHIVE_ERRNO_MISC,
                        "Internal error initializing compression library: invalid library version"
                            .to_string(),
                    ),
                    r => (
                        ARCHIVE_ERRNO_MISC,
                        format!("Internal error initializing compression library:  Zlib error {r}"),
                    ),
                };
                up.archive().set_error(errno, msg);
                Status::Fatal
            }
        }
    }

    // C: consume_trailer
    fn consume_trailer(&mut self, up: &mut Upstream<'_>) -> Status {
        self.in_stream = false;
        // inflateEnd cannot fail here.
        self.inflater = None;

        // GZip trailer is a fixed 8 byte structure.
        let a = up.ahead(8);
        if a.data.is_none() || a.avail == 0 {
            return Status::Fatal;
        }

        // XXX TODO: Verify the length and CRC.

        // We've verified the trailer, so consume it now.
        up.consume(8);
        Status::Ok
    }
}

impl FilterReader for GzipFilter {
    // C: gzip_filter_read
    fn read<'a>(&'a mut self, up: &mut Upstream<'_>) -> Result<&'a [u8], Status> {
        // Empty our output buffer.
        let mut out_pos = 0usize;

        // Try to fill the output buffer.
        while out_pos < self.out_block.len() && !self.eof {
            // If we're not in a stream, read a header and initialize the
            // decompression library.
            if !self.in_stream {
                let ret = self.consume_header(up);
                if ret == Status::Eof {
                    self.eof = true;
                    break;
                }
                if ret < Status::Ok {
                    return Err(ret);
                }
            }

            // Peek at the next available data.
            let a = up.ahead(1);
            let (data, avail_in) = match a.data {
                None => {
                    up.archive()
                        .set_error(ARCHIVE_ERRNO_MISC, "truncated gzip input");
                    return Err(Status::Fatal);
                }
                Some(d) => (d, a.avail),
            };
            let max_in = isize::MAX;
            let avail_in = avail_in.min(max_in) as usize;
            let inf = self.inflater.as_mut().expect("in_stream implies inflater");

            // Decompress and consume some of that data.
            let (ret, consumed, produced) =
                inf.inflate(&data[..avail_in], &mut self.out_block[out_pos..], 0);
            out_pos += produced;
            match ret {
                Z_OK => {
                    // Decompressor made some progress.
                    up.consume(consumed as i64);
                }
                Z_STREAM_END => {
                    // Found end of stream.
                    up.consume(consumed as i64);
                    // Consume the stream trailer; release the decompression
                    // library.
                    let r = self.consume_trailer(up);
                    if r < Status::Ok {
                        return Err(r);
                    }
                }
                _ => {
                    // Return an error.
                    up.archive()
                        .set_error(ARCHIVE_ERRNO_MISC, "gzip decompression failed");
                    return Err(Status::Fatal);
                }
            }
        }

        // We've read as much as we can.
        Ok(&self.out_block[..out_pos])
    }

    // C: gzip_filter_close
    fn close(&mut self, _up: &mut Upstream<'_>) -> Status {
        // inflateEnd on a live stream always returns Z_OK.
        self.inflater = None;
        self.in_stream = false;
        Status::Ok
    }

    // C: gzip_read_header
    fn read_header(&mut self, _up: &mut Upstream<'_>, entry: &mut Entry) -> Status {
        // A mtime of 0 is considered invalid/missing.
        if self.hdr.mtime != 0 {
            entry.set_mtime(self.hdr.mtime as i64, 0);
        }

        // If the name is available, extract it.
        if let Some(name) = &self.hdr.name {
            entry.set_pathname(name.as_slice());
        }
        Status::Ok
    }
}
