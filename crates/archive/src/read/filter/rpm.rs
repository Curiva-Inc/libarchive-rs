//! C: libarchive/archive_read_support_filter_rpm.c

use std::borrow::Cow;

use crate::endian::archive_be32dec;
use crate::error::*;
use crate::read::{ArchiveRead, FilterBidder, FilterInit, FilterReader, Upstream};
use crate::util::*;

const RPM_LEAD_SIZE: i64 = 96; // Size of 'Lead' section.
const RPM_MIN_HEAD_SIZE: u64 = 16; // Minimum size of 'Head'.

/// C: `archive_read_support_filter_rpm`
pub fn support(ar: &mut ArchiveRead) -> Status {
    ar.register_bidder(Some("rpm"), Box::new(RpmBidder))
}

struct RpmBidder;

impl FilterBidder for RpmBidder {
    // C: rpm_bidder_bid
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32 {
        let a = up.ahead(8);
        let b = match a.data {
            None => return 0,
            Some(b) => b,
        };

        let mut bits_checked = 0;
        // Verify Header Magic Bytes : 0XED 0XAB 0XEE 0XDB
        if b[..4] != [0xED, 0xAB, 0xEE, 0xDB] {
            return 0;
        }
        bits_checked += 32;
        // Check major version.
        if b[4] != 3 && b[4] != 4 {
            return 0;
        }
        bits_checked += 8;
        // Check package type; binary or source.
        if b[6] != 0 {
            return 0;
        }
        bits_checked += 8;
        if b[7] != 0 && b[7] != 1 {
            return 0;
        }
        bits_checked += 8;

        bits_checked
    }

    // C: rpm_bidder_init
    fn init(&mut self, _up: &mut Upstream<'_>) -> Result<FilterInit, Status> {
        Ok(FilterInit {
            reader: Box::new(Rpm {
                total_in: 0,
                hpos: 0,
                hlen: 0,
                header: [0u8; 16],
                state: State::Lead,
                first_header: false,
                out: Vec::new(),
            }),
            name: Cow::Borrowed("rpm"),
            code: ARCHIVE_FILTER_RPM,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Skipping 'Lead' section.
    Lead,
    /// Reading 'Header' section; first 16 bytes.
    Header,
    /// Skipping 'Header' section.
    HeaderData,
    /// Skipping padding data after the 'Header' section.
    Padding,
    /// Reading 'Archive' section.
    Archive,
}

struct Rpm {
    total_in: i64,
    hpos: u64,
    hlen: u64,
    header: [u8; 16],
    state: State,
    first_header: bool,
    /// DEVIATION: copy of the data C returns in place.
    out: Vec<u8>,
}

// C: rpm_limit_bytes
#[inline]
fn rpm_limit_bytes(bytes: u64, max: usize) -> usize {
    if bytes > max as u64 {
        max
    } else {
        bytes as usize
    }
}

impl FilterReader for Rpm {
    // C: rpm_filter_read
    fn read<'a>(&'a mut self, up: &mut Upstream<'_>) -> Result<&'a [u8], Status> {
        self.out.clear();
        let mut total: usize = 0;
        let mut avail_in: isize = 0;
        let mut have_b = false;
        let mut used: isize = 0;
        loop {
            let a = up.ahead(1);
            if !have_b {
                if a.data.is_none() {
                    if a.avail < 0 {
                        return Err(Status::Fatal);
                    } else {
                        break;
                    }
                }
                avail_in = a.avail;
                have_b = true;
            }
            // `b` is the unconsumed upstream data advanced by `used` bytes.
            let data = a.data.unwrap_or(&[]);
            let b = &data[(used as usize).min(data.len())..avail_in as usize];

            match self.state {
                State::Lead => {
                    if self.total_in + (avail_in as i64) < RPM_LEAD_SIZE {
                        used += avail_in;
                    } else {
                        let n = (RPM_LEAD_SIZE - self.total_in) as usize;
                        used += n as isize;
                        self.state = State::Header;
                        self.hpos = 0;
                        self.hlen = 0;
                        self.first_header = true;
                    }
                }
                State::Header => {
                    let n = rpm_limit_bytes(RPM_MIN_HEAD_SIZE - self.hpos, (avail_in - used) as usize);
                    let hp = self.hpos as usize;
                    self.header[hp..hp + n].copy_from_slice(&b[..n]);
                    used += n as isize;
                    self.hpos += n as u64;

                    if self.hpos == RPM_MIN_HEAD_SIZE {
                        if self.header[0] != 0x8e
                            || self.header[1] != 0xad
                            || self.header[2] != 0xe8
                            || self.header[3] != 0x01
                        {
                            if self.first_header {
                                drop(a);
                                up.archive().set_error(
                                    ARCHIVE_ERRNO_FILE_FORMAT,
                                    "Unrecognized rpm header",
                                );
                                return Err(Status::Fatal);
                            }
                            self.state = State::Archive;
                            self.out.extend_from_slice(&self.header);
                            total = RPM_MIN_HEAD_SIZE as usize;
                        } else {
                            // Calculate 'Header' length.
                            let section = archive_be32dec(&self.header[8..12]) as u64;
                            let bytes = archive_be32dec(&self.header[12..16]) as u64;
                            self.hlen = self
                                .hpos
                                .wrapping_add(section.wrapping_mul(16))
                                .wrapping_add(bytes);
                            self.state = State::HeaderData;
                            self.first_header = false;
                        }
                    }
                }
                State::HeaderData => {
                    let n = rpm_limit_bytes(self.hlen - self.hpos, (avail_in - used) as usize);
                    used += n as isize;
                    self.hpos += n as u64;
                    if self.hpos == self.hlen {
                        self.state = State::Padding;
                    }
                }
                State::Padding => {
                    let mut bi = 0usize;
                    while used < avail_in {
                        if b[bi] != 0 {
                            // Read next header.
                            self.state = State::Header;
                            self.hpos = 0;
                            self.hlen = 0;
                            break;
                        }
                        bi += 1;
                        used += 1;
                    }
                }
                State::Archive => {
                    // DEVIATION: copy; C returns the upstream buffer in place.
                    self.out.clear();
                    self.out.extend_from_slice(b);
                    total = avail_in as usize;
                    used = avail_in;
                }
            }
            let consume_now = used == avail_in;
            if consume_now {
                self.total_in += used as i64;
                up.consume(used as i64);
                have_b = false;
                used = 0;
            }
            if !(total == 0 && avail_in > 0) {
                break;
            }
        }

        if used > 0 && have_b {
            self.total_in += used as i64;
            up.consume(used as i64);
        }
        Ok(&self.out[..total])
    }

    // C: rpm_filter_close
    fn close(&mut self, _up: &mut Upstream<'_>) -> Status {
        Status::Ok
    }
}
