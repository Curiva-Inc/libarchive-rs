//! C: libarchive/archive_write_add_filter_b64encode.c

use crate::check_magic::*;
use crate::error::*;
use crate::util::*;
use crate::write::{ArchiveWrite, FilterCtx, FilterWriter};

const LBYTES: usize = 57;

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

struct PrivateB64encode {
    mode: i32,
    name: String,
    encoded_buff: Vec<u8>,
    bs: usize,
    hold_len: usize,
    hold: [u8; LBYTES],
}

/// C: `archive_write_add_filter_b64encode`
pub fn add(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_add_filter_b64encode"
    );
    let state = PrivateB64encode {
        mode: 0o644,
        name: "-".to_string(),
        encoded_buff: Vec::new(),
        bs: 0,
        hold_len: 0,
        hold: [0; LBYTES],
    };
    ar.add_filter("b64encode", ARCHIVE_FILTER_UU, Box::new(state));
    Status::Ok
}

/// C: `atol8`
fn atol8(p: &[u8]) -> i64 {
    let mut l: i64 = 0;
    for &c in p {
        if (b'0'..=b'7').contains(&c) {
            l = l.wrapping_shl(3);
            l |= (c - b'0') as i64;
        } else {
            break;
        }
    }
    l
}

/// C: `la_b64_encode`
fn la_b64_encode(as_: &mut Vec<u8>, p: &[u8]) {
    let mut p = p;
    while p.len() >= 3 {
        as_.push(BASE64[(p[0] >> 2) as usize]);
        as_.push(BASE64[(((p[0] & 0x03) << 4) | ((p[1] & 0xf0) >> 4)) as usize]);
        as_.push(BASE64[(((p[1] & 0x0f) << 2) | ((p[2] & 0xc0) >> 6)) as usize]);
        as_.push(BASE64[(p[2] & 0x3f) as usize]);
        p = &p[3..];
    }
    if !p.is_empty() {
        as_.push(BASE64[(p[0] >> 2) as usize]);
        let mut c = (p[0] & 0x03) << 4;
        if p.len() == 1 {
            as_.push(BASE64[c as usize]);
            as_.push(b'=');
            as_.push(b'=');
        } else {
            c |= (p[1] & 0xf0) >> 4;
            as_.push(BASE64[c as usize]);
            c = (p[1] & 0x0f) << 2;
            as_.push(BASE64[c as usize]);
            as_.push(b'=');
        }
    }
    as_.push(b'\n');
}

impl FilterWriter for PrivateB64encode {
    /// C: `archive_filter_b64encode_options`
    fn options(&mut self, f: &mut FilterCtx<'_>, key: &str, value: Option<&str>) -> Option<Status> {
        if key == "mode" {
            let Some(value) = value else {
                f.archive()
                    .set_error(ARCHIVE_ERRNO_MISC, "mode option requires octal digits");
                return Some(Status::Failed);
            };
            self.mode = (atol8(value.as_bytes()) as i32) & 0o777;
            return Some(Status::Ok);
        } else if key == "name" {
            let Some(value) = value else {
                f.archive()
                    .set_error(ARCHIVE_ERRNO_MISC, "name option requires a string");
                return Some(Status::Failed);
            };
            self.name = value.to_string();
            return Some(Status::Ok);
        }
        // The "warn" return just tells the options supervisor that we did not
        // handle it.
        Some(Status::Warn)
    }

    /// C: `archive_filter_b64encode_open`
    fn open(&mut self, f: &mut FilterCtx<'_>) -> Status {
        let mut bs: usize = 65536;
        let bpb = f.ar().get_bytes_per_block() as isize as usize;
        if bpb > bs {
            bs = bpb;
        } else if bpb != 0 {
            bs -= bs % bpb;
        }
        self.bs = bs;
        self.encoded_buff.reserve(bs + 512);
        self.encoded_buff
            .extend_from_slice(format!("begin-base64 {:o} {}\n", self.mode as u32, self.name).as_bytes());
        Status::Ok
    }

    /// C: `archive_filter_b64encode_write`
    fn write(&mut self, f: &mut FilterCtx<'_>, buff: &[u8]) -> Status {
        let mut p = buff;
        let mut ret = Status::Ok;
        if p.is_empty() {
            return ret;
        }
        if self.hold_len != 0 {
            while self.hold_len < LBYTES && !p.is_empty() {
                self.hold[self.hold_len] = p[0];
                self.hold_len += 1;
                p = &p[1..];
            }
            if self.hold_len < LBYTES {
                return ret;
            }
            let hold = self.hold;
            la_b64_encode(&mut self.encoded_buff, &hold);
            self.hold_len = 0;
        }
        while p.len() >= LBYTES {
            la_b64_encode(&mut self.encoded_buff, &p[..LBYTES]);
            p = &p[LBYTES..];
        }
        // Save remaining bytes.
        if !p.is_empty() {
            self.hold[..p.len()].copy_from_slice(p);
            self.hold_len = p.len();
        }
        while self.encoded_buff.len() >= self.bs {
            ret = f.write_next(&self.encoded_buff[..self.bs]);
            self.encoded_buff.drain(..self.bs);
        }
        ret
    }

    /// C: `archive_filter_b64encode_close`
    fn close(&mut self, f: &mut FilterCtx<'_>) -> Status {
        // Flush remaining bytes.
        if self.hold_len != 0 {
            let hold = self.hold;
            la_b64_encode(&mut self.encoded_buff, &hold[..self.hold_len]);
        }
        self.encoded_buff.extend_from_slice(b"====\n");
        // Write the last block.
        f.ar().set_bytes_in_last_block(1);
        f.write_next(&self.encoded_buff)
    }

    /// C: `archive_filter_b64encode_free`
    fn free(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.encoded_buff = Vec::new();
        Status::Ok
    }
}
