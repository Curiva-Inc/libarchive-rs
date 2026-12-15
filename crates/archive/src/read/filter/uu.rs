//! C: libarchive/archive_read_support_filter_uu.c

use std::borrow::Cow;

use crate::entry::{Entry, AE_IFREG};
use crate::error::*;
use crate::read::{ArchiveRead, FilterBidder, FilterInit, FilterReader, Upstream};
use crate::util::*;

/// Maximum lookahead during bid phase.
const UUENCODE_BID_MAX_READ: usize = 128 * 1024; // in bytes

const UUENCODE_MAX_LINE_LENGTH: usize = 34 * 1024; // in bytes

const OUT_BUFF_SIZE: usize = 64 * 1024;

const ST_FIND_HEAD: i32 = 0;
const ST_READ_UU: i32 = 1;
const ST_UUEND: i32 = 2;
const ST_READ_BASE64: i32 = 3;
const ST_IGNORE: i32 = 4;

/// C: `archive_read_support_filter_uu`
pub fn support(ar: &mut ArchiveRead) -> Status {
    ar.register_bidder(Some("uu"), Box::new(UuBidder))
}

static ASCII: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 13, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

static UUCHAR: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

static BASE64: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

static BASE64NUM: [i32; 128] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 62, 0, 0, 0, 63,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 0, 0, 0, 0, 0, 0,
    0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 0, 0, 0, 0, 0,
    0, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
    41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 0, 0, 0, 0, 0,
];

#[inline]
fn at(b: &[u8], i: usize) -> u8 {
    b.get(i).copied().unwrap_or(0)
}

#[inline]
fn uudecode_c(c: u8) -> i32 {
    ((c as i32) - 0x20) & 0x3f
}

// C: get_line
/// Returns `(len, nlsize)`; `len == -1` for a non-ascii or control character.
fn get_line(b: &[u8], avail: isize) -> (isize, isize) {
    let mut len: isize = 0;
    while len < avail {
        let c = at(b, len as usize);
        match ASCII[c as usize] {
            0 => {
                // Non-ascii character or control character.
                return (-1, 0);
            }
            b'\r' => {
                if avail - len > 1 && at(b, len as usize + 1) == b'\n' {
                    return (len + 2, 2);
                }
                return (len + 1, 1);
            }
            b'\n' => {
                return (len + 1, 1);
            }
            _ => {
                len += 1;
            }
        }
    }
    (avail, 0)
}

/// State of `bid_get_line`'s `b`/`avail`/`ravail`/`nbytes_read` out-parameters.
/// `buf` is a copy of the last `__archive_read_filter_ahead` result and `off`
/// is C's `b - buffer_start`; C's `*avail` is `ravail - off` until `bid` adjusts
/// it separately.
struct BidBuf {
    buf: Vec<u8>,
    off: usize,
    ravail: isize,
    nbytes_read: usize,
}

impl BidBuf {
    fn avail(&self) -> isize {
        self.ravail - self.off as isize
    }
}

// C: bid_get_line
/// Returns `(len, nl)`.
fn bid_get_line(up: &mut Upstream<'_>, st: &mut BidBuf) -> (isize, isize) {
    let mut quit = false;
    let mut nl: isize;
    let mut len: isize;
    if st.avail() == 0 {
        nl = 0;
        len = 0;
    } else {
        let r = get_line(&st.buf[st.off..], st.avail());
        len = r.0;
        nl = r.1;
    }

    // Read bytes more while it does not reach the end of line.
    while nl == 0 && len == st.avail() && !quit && st.nbytes_read < UUENCODE_BID_MAX_READ {
        let mut nbytes_req = (((st.ravail + 1023) as u64) & 0xFFFF_FC00) as usize;
        // Increase reading bytes if it is not enough to at least new two lines.
        if nbytes_req < (st.ravail as usize) + 160 {
            nbytes_req <<= 1;
        }

        let a = up.ahead(nbytes_req);
        let new_avail;
        match a.data {
            None => {
                let short = a.avail;
                if st.ravail >= short {
                    return (0, nl);
                }
                // Reading bytes reaches the end of a stream.
                let a2 = up.ahead(short as usize);
                match a2.data {
                    Some(d) => {
                        st.buf.clear();
                        st.buf.extend_from_slice(&d[..a2.avail as usize]);
                        new_avail = a2.avail;
                    }
                    None => return (0, nl),
                }
                quit = true;
            }
            Some(d) => {
                st.buf.clear();
                st.buf.extend_from_slice(&d[..a.avail as usize]);
                new_avail = a.avail;
            }
        }
        st.nbytes_read = new_avail as usize;
        st.ravail = new_avail;
        // *b += diff; *avail -= diff: the offset is unchanged.
        let tested = len; // Skip some bytes we already determined.
        let r = get_line(&st.buf[st.off + tested as usize..], st.avail() - tested);
        len = r.0;
        nl = r.1;
        if len >= 0 {
            len += tested;
        }
    }
    (len, nl)
}

struct UuBidder;

impl FilterBidder for UuBidder {
    // C: uudecode_bidder_bid
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32 {
        let a = up.ahead(1);
        let first = match a.data {
            None => return 0,
            Some(b) => b[..a.avail as usize].to_vec(),
        };

        let firstline_init = 20;
        let mut firstline = firstline_init;
        let mut st = BidBuf {
            ravail: first.len() as isize,
            nbytes_read: first.len(),
            buf: first,
            off: 0,
        };
        let mut l: usize;
        let mut len: isize;
        let mut nl: isize;
        loop {
            (len, nl) = bid_get_line(up, &mut st);
            if len < 0 || nl == 0 {
                return 0; // No match found.
            }
            let b = &st.buf[st.off..];
            if len - nl >= 11 && b.starts_with(b"begin ") {
                l = 6;
            } else if len - nl >= 18 && b.starts_with(b"begin-base64 ") {
                l = 13;
            } else {
                l = 0;
            }

            if l > 0
                && (at(b, l) < b'0'
                    || at(b, l) > b'7'
                    || at(b, l + 1) < b'0'
                    || at(b, l + 1) > b'7'
                    || at(b, l + 2) < b'0'
                    || at(b, l + 2) > b'7'
                    || at(b, l + 3) != b' ')
            {
                l = 0;
            }

            st.off += len as usize;
            if l != 0 {
                break;
            }
            firstline = 0;

            // Do not read more than UUENCODE_BID_MAX_READ bytes
            if st.nbytes_read >= UUENCODE_BID_MAX_READ {
                return 0;
            }
        }
        let mut avail = st.avail();
        if avail == 0 {
            return 0;
        }
        (len, nl) = bid_get_line(up, &mut st);
        if len < 0 || nl == 0 {
            return 0; // There are non-ascii characters.
        }
        avail = st.avail() - len;
        // `bid_get_line` may have refetched; from here C's `avail` and `b`
        // are tracked separately (b stays at the start of this line).
        let mut bp = st.off;
        let buf = &st.buf;

        if l == 6 {
            // "begin "
            if UUCHAR[at(buf, bp) as usize] == 0 {
                return 0;
            }
            // Get a length of decoded bytes.
            let mut ll = uudecode_c(at(buf, bp)) as isize;
            bp += 1;
            len -= 1;
            if ll > 45 {
                // Normally, maximum length is 45(character 'M').
                return 0;
            }
            if ll > len - nl {
                return 0; // Line too short.
            }
            while ll != 0 {
                if UUCHAR[at(buf, bp) as usize] == 0 {
                    return 0;
                }
                bp += 1;
                len -= 1;
                ll -= 1;
            }
            let c = at(buf, bp);
            if len - nl == 1 && (UUCHAR[c as usize] != 0 || c.is_ascii_lowercase()) {
                // Check sum. / Padding data(MINIX).
                bp += 1;
                len -= 1;
            }
            bp += nl as usize;
            if avail != 0 && UUCHAR[at(buf, bp) as usize] != 0 {
                return firstline + 30;
            }
        } else if l == 13 {
            // "begin-base64 "
            while len - nl > 0 {
                let c = at(buf, bp);
                bp += 1;
                if BASE64[c as usize] == 0 {
                    return 0;
                }
                len -= 1;
            }
            bp += nl as usize;

            let rest = buf.get(bp..).unwrap_or(&[]);
            if avail >= 5 && rest.starts_with(b"====\n") {
                return firstline + 40;
            }
            if avail >= 6 && rest.starts_with(b"====\r\n") {
                return firstline + 40;
            }
            if avail > 0 && BASE64[at(buf, bp) as usize] != 0 {
                return firstline + 30;
            }
        }

        0
    }

    // C: uudecode_bidder_init
    fn init(&mut self, _up: &mut Upstream<'_>) -> Result<FilterInit, Status> {
        Ok(FilterInit {
            reader: Box::new(Uudecode {
                total: 0,
                in_buff: Vec::new(),
                in_cnt: 0,
                out_buff: vec![0u8; OUT_BUFF_SIZE],
                state: ST_FIND_HEAD,
                mode: 0,
                mode_set: false,
                name: None,
            }),
            name: Cow::Borrowed("uu"),
            code: ARCHIVE_FILTER_UU,
        })
    }
}

struct Uudecode {
    total: i64,
    /// Saved partial line (`in_buff[..in_cnt]`).
    in_buff: Vec<u8>,
    in_cnt: usize,
    out_buff: Vec<u8>,
    state: i32,
    mode: u32,
    mode_set: bool,
    name: Option<Vec<u8>>,
}

/// What one pass over the available data decided (C control flow out of the
/// `for` loop, plus the `return (ARCHIVE_FATAL)` error paths).
enum Pass {
    Finish { used: isize, total: usize },
    /// `goto read_more` after consuming `ravail` bytes.
    ReadMore { consume: isize },
    Error(i32, &'static str),
}

impl Uudecode {
    // C: uudecode_filter_read (one trip through `read_more:`)
    fn process(&mut self, d_up: &[u8]) -> Pass {
        let mut avail_in = d_up.len() as isize;
        let mut used: isize = 0;
        let mut total: usize = 0;
        let ravail = avail_in;
        if self.state == ST_IGNORE {
            used = avail_in;
            return Self::finish(ravail, avail_in, used, total);
        }
        let joined: Vec<u8>;
        let d: &[u8] = if self.in_cnt != 0 {
            if self.in_cnt > UUENCODE_MAX_LINE_LENGTH {
                return Pass::Error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid format data");
            }
            // If there is remaining data which is saved by previous calling,
            // use it first.
            let mut j = Vec::with_capacity(self.in_cnt + d_up.len());
            j.extend_from_slice(&self.in_buff[..self.in_cnt]);
            j.extend_from_slice(d_up);
            joined = j;
            avail_in += self.in_cnt as isize;
            self.in_cnt = 0;
            &joined
        } else {
            d_up
        };

        while used < avail_in {
            let pos = used as usize;
            let b = &d[pos..];
            let (len, nl) = get_line(b, avail_in - used);
            if len < 0 {
                // Non-ascii character is found.
                if self.state == ST_FIND_HEAD && (self.total > 0 || total > 0) {
                    self.state = ST_IGNORE;
                    used = avail_in;
                    return Self::finish(ravail, avail_in, used, total);
                }
                return Pass::Error(ARCHIVE_ERRNO_MISC, "Insufficient compressed data");
            }
            let llen = len;
            if nl == 0 && self.state != ST_UUEND {
                if total == 0 && ravail <= 0 {
                    // There is nothing more to read, fail
                    return Pass::Error(ARCHIVE_ERRNO_FILE_FORMAT, "Missing format data");
                }
                // Save remaining data which does not contain NL('\n','\r').
                self.in_buff.clear();
                self.in_buff.extend_from_slice(&b[..len as usize]);
                self.in_cnt = len as usize;
                if total == 0 {
                    // Do not return 0; it means end-of-file. We should try to
                    // read bytes more.
                    return Pass::ReadMore { consume: ravail };
                }
                used += len;
                break;
            }
            match self.state {
                ST_READ_UU => {
                    if total as isize + len * 2 > OUT_BUFF_SIZE as isize {
                        return Self::finish(ravail, avail_in, used, total);
                    }
                    let mut body = len - nl;
                    if UUCHAR[at(b, 0) as usize] == 0 || body <= 0 {
                        return Pass::Error(ARCHIVE_ERRNO_MISC, "Insufficient compressed data");
                    }
                    let mut bi = 0usize;
                    // Get length of undecoded bytes of current line.
                    let mut l = uudecode_c(at(b, bi)) as isize;
                    bi += 1;
                    body -= 1;
                    if l > body {
                        return Pass::Error(ARCHIVE_ERRNO_MISC, "Insufficient compressed data");
                    }
                    if l == 0 {
                        self.state = ST_UUEND;
                    } else {
                        while l > 0 {
                            if UUCHAR[at(b, bi) as usize] == 0
                                || UUCHAR[at(b, bi + 1) as usize] == 0
                            {
                                break;
                            }
                            let mut n = uudecode_c(at(b, bi)) << 18;
                            bi += 1;
                            n |= uudecode_c(at(b, bi)) << 12;
                            bi += 1;
                            self.out_buff[total] = (n >> 16) as u8;
                            total += 1;
                            l -= 1;

                            if l > 0 {
                                if UUCHAR[at(b, bi) as usize] == 0 {
                                    break;
                                }
                                n |= uudecode_c(at(b, bi)) << 6;
                                bi += 1;
                                self.out_buff[total] = ((n >> 8) & 0xFF) as u8;
                                total += 1;
                                l -= 1;
                            }
                            if l > 0 {
                                if UUCHAR[at(b, bi) as usize] == 0 {
                                    break;
                                }
                                n |= uudecode_c(at(b, bi));
                                bi += 1;
                                self.out_buff[total] = (n & 0xFF) as u8;
                                total += 1;
                                l -= 1;
                            }
                        }
                        if l != 0 {
                            return Pass::Error(ARCHIVE_ERRNO_MISC, "Insufficient compressed data");
                        }
                    }
                }
                ST_UUEND => {
                    if len - nl == 3 && b.starts_with(b"end") {
                        self.state = ST_FIND_HEAD;
                    } else {
                        return Pass::Error(ARCHIVE_ERRNO_MISC, "Insufficient compressed data");
                    }
                }
                ST_READ_BASE64 => {
                    if total as isize + len * 2 > OUT_BUFF_SIZE as isize {
                        return Self::finish(ravail, avail_in, used, total);
                    }
                    let mut l = len - nl;
                    let mut bi = 0usize;
                    if l >= 3 && at(b, 0) == b'=' && at(b, 1) == b'=' && at(b, 2) == b'=' {
                        self.state = ST_FIND_HEAD;
                    } else {
                        while l > 0 {
                            if BASE64[at(b, bi) as usize] == 0
                                || BASE64[at(b, bi + 1) as usize] == 0
                            {
                                break;
                            }
                            let mut n = BASE64NUM[at(b, bi) as usize] << 18;
                            bi += 1;
                            n |= BASE64NUM[at(b, bi) as usize] << 12;
                            bi += 1;
                            self.out_buff[total] = (n >> 16) as u8;
                            total += 1;
                            l -= 2;

                            if l > 0 {
                                if at(b, bi) == b'=' {
                                    break;
                                }
                                if BASE64[at(b, bi) as usize] == 0 {
                                    break;
                                }
                                n |= BASE64NUM[at(b, bi) as usize] << 6;
                                bi += 1;
                                self.out_buff[total] = ((n >> 8) & 0xFF) as u8;
                                total += 1;
                                l -= 1;
                            }
                            if l > 0 {
                                if at(b, bi) == b'=' {
                                    break;
                                }
                                if BASE64[at(b, bi) as usize] == 0 {
                                    break;
                                }
                                n |= BASE64NUM[at(b, bi) as usize];
                                bi += 1;
                                self.out_buff[total] = (n & 0xFF) as u8;
                                total += 1;
                                l -= 1;
                            }
                        }
                        if l != 0 && at(b, bi) != b'=' {
                            return Pass::Error(ARCHIVE_ERRNO_MISC, "Insufficient compressed data");
                        }
                    }
                }
                _ => {
                    // ST_FIND_HEAD (and default)
                    // Do not read more than UUENCODE_BID_MAX_READ bytes
                    if total as isize + len >= UUENCODE_BID_MAX_READ as isize {
                        return Pass::Error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid format data");
                    }
                    let mut l: usize = if len - nl >= 11 && b.starts_with(b"begin ") {
                        6
                    } else if len - nl >= 18 && b.starts_with(b"begin-base64 ") {
                        13
                    } else {
                        0
                    };
                    if l != 0
                        && at(b, l) >= b'0'
                        && at(b, l) <= b'7'
                        && at(b, l + 1) >= b'0'
                        && at(b, l + 1) <= b'7'
                        && at(b, l + 2) >= b'0'
                        && at(b, l + 2) <= b'7'
                        && at(b, l + 3) == b' '
                    {
                        self.state = if l == 6 { ST_READ_UU } else { ST_READ_BASE64 };
                        self.mode = ((at(b, l) - b'0') as u32) * 64
                            + ((at(b, l + 1) - b'0') as u32) * 8
                            + (at(b, l + 2) - b'0') as u32;
                        self.mode_set = true;
                        let namelen = len - nl - 4 - l as isize;
                        if namelen > 1 {
                            l += 4;
                            let src = &b[l..l + namelen as usize];
                            let end = src.iter().position(|&c| c == 0).unwrap_or(src.len());
                            self.name = Some(src[..end].to_vec());
                        }
                    }
                }
            }
            used += llen;
        }
        Self::finish(ravail, avail_in, used, total)
    }

    fn finish(ravail: isize, avail_in: isize, mut used: isize, total: usize) -> Pass {
        if ravail < avail_in {
            used -= avail_in - ravail;
        }
        Pass::Finish { used, total }
    }
}

impl FilterReader for Uudecode {
    // C: uudecode_filter_read
    fn read<'a>(&'a mut self, up: &mut Upstream<'_>) -> Result<&'a [u8], Status> {
        loop {
            // read_more:
            let a = up.ahead(1);
            if a.data.is_none() && a.avail < 0 {
                return Err(Status::Fatal);
            }
            let pass = {
                // Quiet a code analyzer; make sure avail_in must be zero when d
                // is NULL.
                let d: &[u8] = match a.data {
                    Some(d) => &d[..a.avail as usize],
                    None => &[],
                };
                self.process(d)
            };
            match pass {
                Pass::Error(errno, msg) => {
                    up.archive().set_error(errno, msg);
                    return Err(Status::Fatal);
                }
                Pass::ReadMore { consume } => {
                    up.consume(consume as i64);
                    continue;
                }
                Pass::Finish { used, total } => {
                    up.consume(used as i64);
                    self.total += total as i64;
                    return Ok(&self.out_buff[..total]);
                }
            }
        }
    }

    // C: uudecode_filter_close
    fn close(&mut self, _up: &mut Upstream<'_>) -> Status {
        Status::Ok
    }

    // C: uudecode_read_header
    fn read_header(&mut self, _up: &mut Upstream<'_>, entry: &mut Entry) -> Status {
        if self.mode_set {
            entry.set_mode(AE_IFREG | self.mode);
        }

        if let Some(name) = &self.name {
            entry.set_pathname(name.as_slice());
        }
        Status::Ok
    }
}
