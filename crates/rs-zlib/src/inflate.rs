// Port of zlib 1.3.1 inflate.c / inflate.h (Copyright (C) 1995-2022 Mark Adler; zlib licence, see LICENSE.zlib).
//
// The C `z_stream` + `inflate_state` pair is one `Inflater`. The C API passes `next_in/avail_in` and
// `next_out/avail_out` through the stream; here `inflate()` takes the input and output slices of one call and
// reports how many bytes were consumed and produced (C: inlen - avail_in, outcap - avail_out).
// DEVIATIONS: inflateBack, inflateUndermine (INFLATE_ALLOW_INVALID_DISTANCE_TOOFAR_ARRR is not defined in the
// reference build, so `sane` is always 1) and allocation failures (Z_MEM_ERROR) are not ported.
use crate::adler32::adler32_z;
use crate::consts::*;
use crate::crc32::crc32_z;
use crate::gzheader::GzHeader;
use crate::inftrees::{inflate_table, Code, CodeType, DISTFIX, ENOUGH, LENFIX};

/// C: inflate.h:inflate_mode (declaration order matters: the C compares modes with `<`)
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Mode {
    Head,
    Flags,
    Time,
    Os,
    ExLen,
    Extra,
    Name,
    Comment,
    HCrc,
    DictId,
    Dict,
    Type,
    TypeDo,
    Stored,
    Copy_,
    Copy,
    Table,
    LenLens,
    CodeLens,
    Len_,
    Len,
    LenExt,
    Dist,
    DistExt,
    Match,
    Lit,
    Check,
    Length,
    Done,
    Bad,
    #[allow(dead_code)] // C: allocation failure, never entered here
    Mem,
    Sync,
}

/// Which table `lencode` / `distcode` points to (C: a pointer into `codes[]` or into the static fixed tables).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CodeRef {
    Codes(usize),
    LenFix,
    DistFix,
}

const ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

#[inline]
fn zswap32(q: u64) -> u64 {
    ((q >> 24) & 0xff) + ((q >> 8) & 0xff00) + ((q & 0xff00) << 8) + ((q & 0xff) << 24)
}

/// A zlib/gzip/raw decompression stream (C: `z_stream` set up by `inflateInit2`).
#[derive(Clone)]
pub struct Inflater {
    // z_stream fields
    pub(crate) total_in: u64,
    pub(crate) total_out: u64,
    pub(crate) adler: u64,
    pub(crate) data_type: i32,
    pub(crate) msg: Option<&'static str>,
    // inflate_state fields
    pub(crate) mode: Mode,
    pub(crate) last: i32,
    pub(crate) wrap: i32,
    pub(crate) havedict: i32,
    pub(crate) flags: i32,
    pub(crate) dmax: u32,
    pub(crate) check: u64,
    pub(crate) total: u64,
    pub(crate) head: Option<GzHeader>,
    pub(crate) wbits: u32,
    pub(crate) wsize: u32,
    pub(crate) whave: u32,
    pub(crate) wnext: u32,
    pub(crate) window: Vec<u8>, // empty = not allocated (C: NULL)
    pub(crate) hold: u64,
    pub(crate) bits: u32,
    pub(crate) length: u32,
    pub(crate) offset: u32,
    pub(crate) extra: u32,
    pub(crate) lencode: CodeRef,
    pub(crate) distcode: CodeRef,
    pub(crate) lenbits: u32,
    pub(crate) distbits: u32,
    pub(crate) ncode: u32,
    pub(crate) nlen: u32,
    pub(crate) ndist: u32,
    pub(crate) have: u32,
    pub(crate) next: usize, // offset into `codes`
    pub(crate) lens: [u16; 320],
    pub(crate) work: [u16; 288],
    pub(crate) codes: Vec<Code>,
    pub(crate) sane: i32,
    pub(crate) back: i32,
    pub(crate) was: u32,
}

/// Cursor state of one `inflate()` call that `inflate_fast` shares (C: strm->next_in/avail_in/next_out/avail_out).
pub(crate) struct Io {
    pub next: usize,
    pub have: u32,
    pub put: usize,
    pub left: u32,
}

fn set_at(v: &mut Vec<u8>, idx: usize, val: u8) {
    if idx < v.len() {
        v[idx] = val;
    } else {
        v.resize(idx, 0);
        v.push(val);
    }
}

impl Inflater {
    /// C: inflate.c:inflateInit2_. Errors: `Z_STREAM_ERROR` for a bad `windowBits`.
    pub fn new(window_bits: i32) -> Result<Inflater, i32> {
        let mut s = Inflater {
            total_in: 0,
            total_out: 0,
            adler: 0,
            data_type: 0,
            msg: None,
            mode: Mode::Head, // to pass state test in inflateReset2()
            last: 0,
            wrap: 0,
            havedict: 0,
            flags: 0,
            dmax: 0,
            check: 0,
            total: 0,
            head: None,
            wbits: 0,
            wsize: 0,
            whave: 0,
            wnext: 0,
            window: Vec::new(),
            hold: 0,
            bits: 0,
            length: 0,
            offset: 0,
            extra: 0,
            lencode: CodeRef::Codes(0),
            distcode: CodeRef::Codes(0),
            lenbits: 0,
            distbits: 0,
            ncode: 0,
            nlen: 0,
            ndist: 0,
            have: 0,
            next: 0,
            lens: [0; 320],
            work: [0; 288],
            codes: vec![Code::default(); ENOUGH],
            sane: 1,
            back: 0,
            was: 0,
        };
        let ret = s.reset2(window_bits);
        if ret != Z_OK {
            return Err(ret);
        }
        Ok(s)
    }

    // C: inflate.c:inflateResetKeep
    fn reset_keep(&mut self) -> i32 {
        self.total_in = 0;
        self.total_out = 0;
        self.total = 0;
        self.msg = None;
        if self.wrap != 0 {
            // to support ill-conceived Java test suite
            self.adler = (self.wrap & 1) as u64;
        }
        self.mode = Mode::Head;
        self.last = 0;
        self.havedict = 0;
        self.flags = -1;
        self.dmax = 32768;
        self.head = None;
        self.hold = 0;
        self.bits = 0;
        self.lencode = CodeRef::Codes(0);
        self.distcode = CodeRef::Codes(0);
        self.next = 0;
        self.sane = 1;
        self.back = -1;
        Z_OK
    }

    /// C: inflate.c:inflateReset
    pub fn reset(&mut self) -> i32 {
        self.wsize = 0;
        self.whave = 0;
        self.wnext = 0;
        self.reset_keep()
    }

    /// C: inflate.c:inflateReset2
    pub fn reset2(&mut self, window_bits: i32) -> i32 {
        let mut window_bits = window_bits;
        let wrap;
        // extract wrap request from windowBits parameter
        if window_bits < 0 {
            if window_bits < -15 {
                return Z_STREAM_ERROR;
            }
            wrap = 0;
            window_bits = -window_bits;
        } else {
            wrap = (window_bits >> 4) + 5;
            if window_bits < 48 {
                window_bits &= 15;
            }
        }
        // set number of window bits, free window if different
        if window_bits != 0 && !(8..=15).contains(&window_bits) {
            return Z_STREAM_ERROR;
        }
        if !self.window.is_empty() && self.wbits != window_bits as u32 {
            self.window = Vec::new();
        }
        // update state and reset the rest of it
        self.wrap = wrap;
        self.wbits = window_bits as u32;
        self.reset()
    }

    /// C: inflate.c:inflatePrime
    pub fn prime(&mut self, bits: i32, value: i32) -> i32 {
        if bits == 0 {
            return Z_OK;
        }
        if bits < 0 {
            self.hold = 0;
            self.bits = 0;
            return Z_OK;
        }
        if bits > 16 || self.bits + bits as u32 > 32 {
            return Z_STREAM_ERROR;
        }
        let value = (value as i64 & ((1i64 << bits) - 1)) as u32;
        self.hold = self.hold.wrapping_add((value as u64) << self.bits);
        self.bits += bits as u32;
        Z_OK
    }

    // C: inflate.c:fixedtables
    fn fixedtables(&mut self) {
        self.lencode = CodeRef::LenFix;
        self.lenbits = 9;
        self.distcode = CodeRef::DistFix;
        self.distbits = 5;
    }

    #[inline]
    pub(crate) fn lencode_at(&self, idx: usize) -> Code {
        match self.lencode {
            CodeRef::Codes(o) => self.codes[o + idx],
            CodeRef::LenFix => LENFIX[idx],
            CodeRef::DistFix => DISTFIX[idx],
        }
    }

    #[inline]
    pub(crate) fn distcode_at(&self, idx: usize) -> Code {
        match self.distcode {
            CodeRef::Codes(o) => self.codes[o + idx],
            CodeRef::LenFix => LENFIX[idx],
            CodeRef::DistFix => DISTFIX[idx],
        }
    }

    // C: inflate.c:updatewindow. `buf[..end]` is the output; the last `copy` bytes before `end` are added.
    fn updatewindow(&mut self, buf: &[u8], end: usize, copy: u32) {
        // if it hasn't been done already, allocate space for the window
        if self.window.is_empty() {
            self.window = vec![0u8; 1usize << self.wbits];
        }
        // if window not in use yet, initialize
        if self.wsize == 0 {
            self.wsize = 1 << self.wbits;
            self.wnext = 0;
            self.whave = 0;
        }
        let wsize = self.wsize as usize;
        let mut copy = copy;
        // copy state->wsize or less output bytes into the circular window
        if copy as usize >= wsize {
            self.window[..wsize].copy_from_slice(&buf[end - wsize..end]);
            self.wnext = 0;
            self.whave = self.wsize;
        } else {
            let mut dist = self.wsize - self.wnext;
            if dist > copy {
                dist = copy;
            }
            let wn = self.wnext as usize;
            let src = end - copy as usize;
            self.window[wn..wn + dist as usize].copy_from_slice(&buf[src..src + dist as usize]);
            copy -= dist;
            if copy != 0 {
                let src = end - copy as usize;
                self.window[..copy as usize].copy_from_slice(&buf[src..end]);
                self.wnext = copy;
                self.whave = self.wsize;
            } else {
                self.wnext += dist;
                if self.wnext == self.wsize {
                    self.wnext = 0;
                }
                if self.whave < self.wsize {
                    self.whave += dist;
                }
            }
        }
    }

    fn update_check(&self, check: u64, buf: &[u8]) -> u64 {
        if self.flags != 0 {
            crc32_z(check as u32, Some(buf)) as u64
        } else {
            adler32_z(check as u32, Some(buf)) as u64
        }
    }

    /// C: inflate.c:inflate. Returns (ret, bytes consumed from `input`, bytes written to `output`).
    pub fn inflate(&mut self, input: &[u8], output: &mut [u8], flush: i32) -> (i32, usize, usize) {
        let input = &input[..input.len().min(u32::MAX as usize)];
        let output_len = output.len().min(u32::MAX as usize);
        let output = &mut output[..output_len];

        if self.mode == Mode::Type {
            self.mode = Mode::TypeDo; // skip check
        }
        // LOAD()
        let mut put: usize = 0;
        let mut left: u32 = output.len() as u32;
        let mut nx: usize = 0;
        let mut have: u32 = input.len() as u32;
        let mut hold: u64 = self.hold;
        let mut bits: u32 = self.bits;
        let in_start: u32 = have;
        let mut out: u32 = left;
        let mut ret = Z_OK;

        macro_rules! pullbyte {
            ($l:lifetime) => {{
                if have == 0 {
                    break $l;
                }
                have -= 1;
                hold = hold.wrapping_add((input[nx] as u64) << bits);
                nx += 1;
                bits += 8;
            }};
        }
        macro_rules! needbits {
            ($l:lifetime, $n:expr) => {{
                let n_: u32 = $n;
                while bits < n_ {
                    pullbyte!($l);
                }
            }};
        }
        macro_rules! bitsn {
            ($n:expr) => {
                ((hold as u32) & ((1u32 << ($n)) - 1))
            };
        }
        macro_rules! dropbits {
            ($n:expr) => {{
                let n_: u32 = $n;
                hold >>= n_;
                bits = bits.wrapping_sub(n_);
            }};
        }
        macro_rules! initbits {
            () => {{
                hold = 0;
                bits = 0;
            }};
        }
        macro_rules! bytebits {
            () => {{
                hold >>= bits & 7;
                bits -= bits & 7;
            }};
        }
        macro_rules! crc2 {
            ($w:expr) => {{
                let w_: u64 = $w;
                let hb = [w_ as u8, (w_ >> 8) as u8];
                self.check = crc32_z(self.check as u32, Some(&hb)) as u64;
            }};
        }
        macro_rules! crc4 {
            ($w:expr) => {{
                let w_: u64 = $w;
                let hb = [
                    w_ as u8,
                    (w_ >> 8) as u8,
                    (w_ >> 16) as u8,
                    (w_ >> 24) as u8,
                ];
                self.check = crc32_z(self.check as u32, Some(&hb)) as u64;
            }};
        }

        'inf: loop {
            match self.mode {
                Mode::Head => {
                    if self.wrap == 0 {
                        self.mode = Mode::TypeDo;
                        continue;
                    }
                    needbits!('inf, 16);
                    if (self.wrap & 2) != 0 && hold == 0x8b1f {
                        // gzip header
                        if self.wbits == 0 {
                            self.wbits = 15;
                        }
                        self.check = crc32_z(0, None) as u64;
                        crc2!(hold);
                        initbits!();
                        self.mode = Mode::Flags;
                        continue;
                    }
                    if let Some(h) = self.head.as_mut() {
                        h.done = -1;
                    }
                    if (self.wrap & 1) == 0 // check if zlib header allowed
                        || !((bitsn!(8) << 8) as u64).wrapping_add(hold >> 8).is_multiple_of(31)
                    {
                        self.msg = Some("incorrect header check");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    if bitsn!(4) != Z_DEFLATED as u32 {
                        self.msg = Some("unknown compression method");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    dropbits!(4);
                    let len = bitsn!(4) + 8;
                    if self.wbits == 0 {
                        self.wbits = len;
                    }
                    if len > 15 || len > self.wbits {
                        self.msg = Some("invalid window size");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.dmax = 1u32 << len;
                    self.flags = 0; // indicate zlib header
                    self.check = adler32_z(0, None) as u64;
                    self.adler = self.check;
                    self.mode = if hold & 0x200 != 0 {
                        Mode::DictId
                    } else {
                        Mode::Type
                    };
                    initbits!();
                }
                Mode::Flags => {
                    needbits!('inf, 16);
                    self.flags = hold as i32;
                    if (self.flags & 0xff) != Z_DEFLATED {
                        self.msg = Some("unknown compression method");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    if self.flags & 0xe000 != 0 {
                        self.msg = Some("unknown header flags set");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    if let Some(h) = self.head.as_mut() {
                        h.text = ((hold >> 8) & 1) as i32;
                    }
                    if (self.flags & 0x0200) != 0 && (self.wrap & 4) != 0 {
                        crc2!(hold);
                    }
                    initbits!();
                    self.mode = Mode::Time;
                }
                Mode::Time => {
                    needbits!('inf, 32);
                    if let Some(h) = self.head.as_mut() {
                        h.time = hold;
                    }
                    if (self.flags & 0x0200) != 0 && (self.wrap & 4) != 0 {
                        crc4!(hold);
                    }
                    initbits!();
                    self.mode = Mode::Os;
                }
                Mode::Os => {
                    needbits!('inf, 16);
                    if let Some(h) = self.head.as_mut() {
                        h.xflags = (hold & 0xff) as i32;
                        h.os = (hold >> 8) as i32;
                    }
                    if (self.flags & 0x0200) != 0 && (self.wrap & 4) != 0 {
                        crc2!(hold);
                    }
                    initbits!();
                    self.mode = Mode::ExLen;
                }
                Mode::ExLen => {
                    if self.flags & 0x0400 != 0 {
                        needbits!('inf, 16);
                        self.length = hold as u32;
                        if let Some(h) = self.head.as_mut() {
                            h.extra_len = hold as u32;
                        }
                        if (self.flags & 0x0200) != 0 && (self.wrap & 4) != 0 {
                            crc2!(hold);
                        }
                        initbits!();
                    } else if let Some(h) = self.head.as_mut() {
                        h.extra = None;
                    }
                    self.mode = Mode::Extra;
                }
                Mode::Extra => {
                    if self.flags & 0x0400 != 0 {
                        let mut copy = self.length;
                        if copy > have {
                            copy = have;
                        }
                        if copy != 0 {
                            let length = self.length;
                            if let Some(h) = self.head.as_mut() {
                                let extra_len = h.extra_len;
                                let extra_max = h.extra_max;
                                if let Some(ex) = h.extra.as_mut() {
                                    let len = extra_len.wrapping_sub(length);
                                    if len < extra_max {
                                        let n = if len.wrapping_add(copy) > extra_max {
                                            extra_max - len
                                        } else {
                                            copy
                                        } as usize;
                                        let end = len as usize + n;
                                        if ex.len() < end {
                                            ex.resize(end, 0);
                                        }
                                        ex[len as usize..end].copy_from_slice(&input[nx..nx + n]);
                                    }
                                }
                            }
                            if (self.flags & 0x0200) != 0 && (self.wrap & 4) != 0 {
                                self.check = crc32_z(
                                    self.check as u32,
                                    Some(&input[nx..nx + copy as usize]),
                                ) as u64;
                            }
                            have -= copy;
                            nx += copy as usize;
                            self.length -= copy;
                        }
                        if self.length != 0 {
                            break 'inf;
                        }
                    }
                    self.length = 0;
                    self.mode = Mode::Name;
                }
                Mode::Name => {
                    if self.flags & 0x0800 != 0 {
                        if have == 0 {
                            break 'inf;
                        }
                        let mut copy = 0u32;
                        let mut len;
                        loop {
                            len = input[nx + copy as usize] as u32;
                            copy += 1;
                            let length = self.length;
                            if let Some(h) = self.head.as_mut() {
                                let name_max = h.name_max;
                                if let Some(nm) = h.name.as_mut() {
                                    if length < name_max {
                                        set_at(nm, length as usize, len as u8);
                                        self.length += 1;
                                    }
                                }
                            }
                            if !(len != 0 && copy < have) {
                                break;
                            }
                        }
                        if (self.flags & 0x0200) != 0 && (self.wrap & 4) != 0 {
                            self.check =
                                crc32_z(self.check as u32, Some(&input[nx..nx + copy as usize]))
                                    as u64;
                        }
                        have -= copy;
                        nx += copy as usize;
                        if len != 0 {
                            break 'inf;
                        }
                    } else if let Some(h) = self.head.as_mut() {
                        h.name = None;
                    }
                    self.length = 0;
                    self.mode = Mode::Comment;
                }
                Mode::Comment => {
                    if self.flags & 0x1000 != 0 {
                        if have == 0 {
                            break 'inf;
                        }
                        let mut copy = 0u32;
                        let mut len;
                        loop {
                            len = input[nx + copy as usize] as u32;
                            copy += 1;
                            let length = self.length;
                            if let Some(h) = self.head.as_mut() {
                                let comm_max = h.comm_max;
                                if let Some(cm) = h.comment.as_mut() {
                                    if length < comm_max {
                                        set_at(cm, length as usize, len as u8);
                                        self.length += 1;
                                    }
                                }
                            }
                            if !(len != 0 && copy < have) {
                                break;
                            }
                        }
                        if (self.flags & 0x0200) != 0 && (self.wrap & 4) != 0 {
                            self.check =
                                crc32_z(self.check as u32, Some(&input[nx..nx + copy as usize]))
                                    as u64;
                        }
                        have -= copy;
                        nx += copy as usize;
                        if len != 0 {
                            break 'inf;
                        }
                    } else if let Some(h) = self.head.as_mut() {
                        h.comment = None;
                    }
                    self.mode = Mode::HCrc;
                }
                Mode::HCrc => {
                    if self.flags & 0x0200 != 0 {
                        needbits!('inf, 16);
                        if (self.wrap & 4) != 0 && hold != (self.check & 0xffff) {
                            self.msg = Some("header crc mismatch");
                            self.mode = Mode::Bad;
                            continue;
                        }
                        initbits!();
                    }
                    if let Some(h) = self.head.as_mut() {
                        h.hcrc = (self.flags >> 9) & 1;
                        h.done = 1;
                    }
                    self.check = crc32_z(0, None) as u64;
                    self.adler = self.check;
                    self.mode = Mode::Type;
                }
                Mode::DictId => {
                    needbits!('inf, 32);
                    self.check = zswap32(hold);
                    self.adler = self.check;
                    initbits!();
                    self.mode = Mode::Dict;
                }
                Mode::Dict => {
                    if self.havedict == 0 {
                        // RESTORE()
                        self.hold = hold;
                        self.bits = bits;
                        return (
                            Z_NEED_DICT,
                            (in_start - have) as usize,
                            (output_len as u32 - left) as usize,
                        );
                    }
                    self.check = adler32_z(0, None) as u64;
                    self.adler = self.check;
                    self.mode = Mode::Type;
                }
                Mode::Type | Mode::TypeDo => {
                    if self.mode == Mode::Type && (flush == Z_BLOCK || flush == Z_TREES) {
                        break 'inf;
                    }
                    // case TYPEDO:
                    if self.last != 0 {
                        bytebits!();
                        self.mode = Mode::Check;
                        continue;
                    }
                    needbits!('inf, 3);
                    self.last = bitsn!(1) as i32;
                    dropbits!(1);
                    match bitsn!(2) {
                        0 => {
                            // stored block
                            self.mode = Mode::Stored;
                        }
                        1 => {
                            // fixed block
                            self.fixedtables();
                            self.mode = Mode::Len_; // decode codes
                            if flush == Z_TREES {
                                dropbits!(2);
                                break 'inf;
                            }
                        }
                        2 => {
                            // dynamic block
                            self.mode = Mode::Table;
                        }
                        _ => {
                            self.msg = Some("invalid block type");
                            self.mode = Mode::Bad;
                        }
                    }
                    dropbits!(2);
                }
                Mode::Stored => {
                    bytebits!(); // go to byte boundary
                    needbits!('inf, 32);
                    if (hold & 0xffff) != ((hold >> 16) ^ 0xffff) {
                        self.msg = Some("invalid stored block lengths");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.length = hold as u32 & 0xffff;
                    initbits!();
                    self.mode = Mode::Copy_;
                    if flush == Z_TREES {
                        break 'inf;
                    }
                }
                Mode::Copy_ => {
                    self.mode = Mode::Copy;
                }
                Mode::Copy => {
                    let mut copy = self.length;
                    if copy != 0 {
                        if copy > have {
                            copy = have;
                        }
                        if copy > left {
                            copy = left;
                        }
                        if copy == 0 {
                            break 'inf;
                        }
                        let c = copy as usize;
                        output[put..put + c].copy_from_slice(&input[nx..nx + c]);
                        have -= copy;
                        nx += c;
                        left -= copy;
                        put += c;
                        self.length -= copy;
                        continue;
                    }
                    self.mode = Mode::Type;
                }
                Mode::Table => {
                    needbits!('inf, 14);
                    self.nlen = bitsn!(5) + 257;
                    dropbits!(5);
                    self.ndist = bitsn!(5) + 1;
                    dropbits!(5);
                    self.ncode = bitsn!(4) + 4;
                    dropbits!(4);
                    if self.nlen > 286 || self.ndist > 30 {
                        self.msg = Some("too many length or distance symbols");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.have = 0;
                    self.mode = Mode::LenLens;
                }
                Mode::LenLens => {
                    while self.have < self.ncode {
                        needbits!('inf, 3);
                        self.lens[ORDER[self.have as usize]] = bitsn!(3) as u16;
                        self.have += 1;
                        dropbits!(3);
                    }
                    while self.have < 19 {
                        self.lens[ORDER[self.have as usize]] = 0;
                        self.have += 1;
                    }
                    self.next = 0;
                    self.lencode = CodeRef::Codes(self.next);
                    self.lenbits = 7;
                    let r = inflate_table(
                        CodeType::Codes,
                        &self.lens,
                        19,
                        &mut self.codes,
                        &mut self.next,
                        &mut self.lenbits,
                        &mut self.work,
                    );
                    if r != 0 {
                        self.msg = Some("invalid code lengths set");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.have = 0;
                    self.mode = Mode::CodeLens;
                }
                Mode::CodeLens => {
                    let mut bad = false;
                    while self.have < self.nlen + self.ndist {
                        let mut here;
                        loop {
                            here = self.lencode_at(bitsn!(self.lenbits) as usize);
                            if here.bits as u32 <= bits {
                                break;
                            }
                            pullbyte!('inf);
                        }
                        if here.val < 16 {
                            dropbits!(here.bits as u32);
                            self.lens[self.have as usize] = here.val;
                            self.have += 1;
                        } else {
                            let len: u32;
                            let mut copy: u32;
                            if here.val == 16 {
                                needbits!('inf, here.bits as u32 + 2);
                                dropbits!(here.bits as u32);
                                if self.have == 0 {
                                    self.msg = Some("invalid bit length repeat");
                                    self.mode = Mode::Bad;
                                    bad = true;
                                    break;
                                }
                                len = self.lens[self.have as usize - 1] as u32;
                                copy = 3 + bitsn!(2);
                                dropbits!(2);
                            } else if here.val == 17 {
                                needbits!('inf, here.bits as u32 + 3);
                                dropbits!(here.bits as u32);
                                len = 0;
                                copy = 3 + bitsn!(3);
                                dropbits!(3);
                            } else {
                                needbits!('inf, here.bits as u32 + 7);
                                dropbits!(here.bits as u32);
                                len = 0;
                                copy = 11 + bitsn!(7);
                                dropbits!(7);
                            }
                            if self.have + copy > self.nlen + self.ndist {
                                self.msg = Some("invalid bit length repeat");
                                self.mode = Mode::Bad;
                                bad = true;
                                break;
                            }
                            while copy > 0 {
                                copy -= 1;
                                self.lens[self.have as usize] = len as u16;
                                self.have += 1;
                            }
                        }
                    }
                    // handle error breaks in while
                    if bad {
                        continue;
                    }
                    // check for end-of-block code (better have one)
                    if self.lens[256] == 0 {
                        self.msg = Some("invalid code -- missing end-of-block");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    // build code tables
                    self.next = 0;
                    self.lencode = CodeRef::Codes(self.next);
                    self.lenbits = 9;
                    let r = inflate_table(
                        CodeType::Lens,
                        &self.lens,
                        self.nlen as usize,
                        &mut self.codes,
                        &mut self.next,
                        &mut self.lenbits,
                        &mut self.work,
                    );
                    if r != 0 {
                        self.msg = Some("invalid literal/lengths set");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.distcode = CodeRef::Codes(self.next);
                    self.distbits = 6;
                    let nlen = self.nlen as usize;
                    let r = inflate_table(
                        CodeType::Dists,
                        &self.lens[nlen..],
                        self.ndist as usize,
                        &mut self.codes,
                        &mut self.next,
                        &mut self.distbits,
                        &mut self.work,
                    );
                    if r != 0 {
                        self.msg = Some("invalid distances set");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.mode = Mode::Len_;
                    if flush == Z_TREES {
                        break 'inf;
                    }
                }
                Mode::Len_ => {
                    self.mode = Mode::Len;
                }
                Mode::Len => {
                    if have >= 6 && left >= 258 {
                        // RESTORE(); inflate_fast(strm, out); LOAD();
                        self.hold = hold;
                        self.bits = bits;
                        let mut io = Io {
                            next: nx,
                            have,
                            put,
                            left,
                        };
                        self.inflate_fast(input, output, &mut io, out);
                        nx = io.next;
                        have = io.have;
                        put = io.put;
                        left = io.left;
                        hold = self.hold;
                        bits = self.bits;
                        if self.mode == Mode::Type {
                            self.back = -1;
                        }
                        continue;
                    }
                    self.back = 0;
                    let mut here;
                    loop {
                        here = self.lencode_at(bitsn!(self.lenbits) as usize);
                        if here.bits as u32 <= bits {
                            break;
                        }
                        pullbyte!('inf);
                    }
                    if here.op != 0 && (here.op & 0xf0) == 0 {
                        let last = here;
                        loop {
                            here = self.lencode_at(
                                last.val as usize
                                    + (bitsn!(last.bits as u32 + last.op as u32) >> last.bits)
                                        as usize,
                            );
                            if (last.bits as u32 + here.bits as u32) <= bits {
                                break;
                            }
                            pullbyte!('inf);
                        }
                        dropbits!(last.bits as u32);
                        self.back += last.bits as i32;
                    }
                    dropbits!(here.bits as u32);
                    self.back += here.bits as i32;
                    self.length = here.val as u32;
                    if here.op == 0 {
                        self.mode = Mode::Lit;
                        continue;
                    }
                    if here.op & 32 != 0 {
                        self.back = -1;
                        self.mode = Mode::Type;
                        continue;
                    }
                    if here.op & 64 != 0 {
                        self.msg = Some("invalid literal/length code");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.extra = (here.op & 15) as u32;
                    self.mode = Mode::LenExt;
                }
                Mode::LenExt => {
                    if self.extra != 0 {
                        needbits!('inf, self.extra);
                        self.length += bitsn!(self.extra);
                        dropbits!(self.extra);
                        self.back += self.extra as i32;
                    }
                    self.was = self.length;
                    self.mode = Mode::Dist;
                }
                Mode::Dist => {
                    let mut here;
                    loop {
                        here = self.distcode_at(bitsn!(self.distbits) as usize);
                        if here.bits as u32 <= bits {
                            break;
                        }
                        pullbyte!('inf);
                    }
                    if (here.op & 0xf0) == 0 {
                        let last = here;
                        loop {
                            here = self.distcode_at(
                                last.val as usize
                                    + (bitsn!(last.bits as u32 + last.op as u32) >> last.bits)
                                        as usize,
                            );
                            if (last.bits as u32 + here.bits as u32) <= bits {
                                break;
                            }
                            pullbyte!('inf);
                        }
                        dropbits!(last.bits as u32);
                        self.back += last.bits as i32;
                    }
                    dropbits!(here.bits as u32);
                    self.back += here.bits as i32;
                    if here.op & 64 != 0 {
                        self.msg = Some("invalid distance code");
                        self.mode = Mode::Bad;
                        continue;
                    }
                    self.offset = here.val as u32;
                    self.extra = (here.op & 15) as u32;
                    self.mode = Mode::DistExt;
                }
                Mode::DistExt => {
                    if self.extra != 0 {
                        needbits!('inf, self.extra);
                        self.offset += bitsn!(self.extra);
                        dropbits!(self.extra);
                        self.back += self.extra as i32;
                    }
                    self.mode = Mode::Match;
                }
                Mode::Match => {
                    if left == 0 {
                        break 'inf;
                    }
                    let mut copy = out.wrapping_sub(left);
                    let from_window;
                    let mut from: usize;
                    if self.offset > copy {
                        // copy from window
                        copy = self.offset - copy;
                        if copy > self.whave && self.sane != 0 {
                            self.msg = Some("invalid distance too far back");
                            self.mode = Mode::Bad;
                            continue;
                        }
                        if copy > self.wnext {
                            copy -= self.wnext;
                            from = (self.wsize - copy) as usize;
                        } else {
                            from = (self.wnext - copy) as usize;
                        }
                        if copy > self.length {
                            copy = self.length;
                        }
                        from_window = true;
                    } else {
                        // copy from output
                        from = put - self.offset as usize;
                        copy = self.length;
                        from_window = false;
                    }
                    if copy > left {
                        copy = left;
                    }
                    left -= copy;
                    self.length -= copy;
                    for _ in 0..copy {
                        output[put] = if from_window {
                            self.window[from]
                        } else {
                            output[from]
                        };
                        put += 1;
                        from += 1;
                    }
                    if self.length == 0 {
                        self.mode = Mode::Len;
                    }
                }
                Mode::Lit => {
                    if left == 0 {
                        break 'inf;
                    }
                    output[put] = self.length as u8;
                    put += 1;
                    left -= 1;
                    self.mode = Mode::Len;
                }
                Mode::Check => {
                    if self.wrap != 0 {
                        needbits!('inf, 32);
                        out = out.wrapping_sub(left);
                        self.total_out += out as u64;
                        self.total += out as u64;
                        if (self.wrap & 4) != 0 && out != 0 {
                            self.check =
                                self.update_check(self.check, &output[put - out as usize..put]);
                            self.adler = self.check;
                        }
                        out = left;
                        if (self.wrap & 4) != 0
                            && (if self.flags != 0 { hold } else { zswap32(hold) }) != self.check
                        {
                            self.msg = Some("incorrect data check");
                            self.mode = Mode::Bad;
                            continue;
                        }
                        initbits!();
                    }
                    self.mode = Mode::Length;
                }
                Mode::Length => {
                    if self.wrap != 0 && self.flags != 0 {
                        needbits!('inf, 32);
                        if (self.wrap & 4) != 0 && hold != (self.total & 0xffff_ffff) {
                            self.msg = Some("incorrect length check");
                            self.mode = Mode::Bad;
                            continue;
                        }
                        initbits!();
                    }
                    self.mode = Mode::Done;
                }
                Mode::Done => {
                    ret = Z_STREAM_END;
                    break 'inf;
                }
                Mode::Bad => {
                    ret = Z_DATA_ERROR;
                    break 'inf;
                }
                Mode::Mem => {
                    return (Z_MEM_ERROR, 0, 0);
                }
                Mode::Sync => {
                    return (Z_STREAM_ERROR, 0, 0);
                }
            }
        }

        // inf_leave: RESTORE(), then update the total counts and the check value. If there was no progress
        // during the call, return a buffer error. updatewindow() creates and/or updates the window state.
        self.hold = hold;
        self.bits = bits;
        let avail_in = have;
        let avail_out = left;
        let produced_window = out.wrapping_sub(avail_out);
        if self.wsize != 0
            || (out != avail_out
                && self.mode < Mode::Bad
                && (self.mode < Mode::Check || flush != Z_FINISH))
        {
            self.updatewindow(output, put, produced_window);
        }
        let inn = in_start - avail_in;
        let outn = out.wrapping_sub(avail_out);
        self.total_in += inn as u64;
        self.total_out += outn as u64;
        self.total += outn as u64;
        if (self.wrap & 4) != 0 && outn != 0 {
            self.check = self.update_check(self.check, &output[put - outn as usize..put]);
            self.adler = self.check;
        }
        self.data_type = self.bits as i32
            + if self.last != 0 { 64 } else { 0 }
            + if self.mode == Mode::Type { 128 } else { 0 }
            + if self.mode == Mode::Len_ || self.mode == Mode::Copy_ {
                256
            } else {
                0
            };
        if ((inn == 0 && outn == 0) || flush == Z_FINISH) && ret == Z_OK {
            ret = Z_BUF_ERROR;
        }
        (
            ret,
            (in_start - avail_in) as usize,
            (output_len as u32 - avail_out) as usize,
        )
    }

    /// C: inflate.c:inflateGetDictionary (returns the dictionary bytes; at most `cap` bytes are produced)
    pub fn get_dictionary(&mut self, cap: usize) -> (i32, Vec<u8>) {
        let mut v = Vec::new();
        if self.whave != 0 {
            let (wn, wh) = (self.wnext as usize, self.whave as usize);
            v.extend_from_slice(&self.window[wn..wh]);
            v.extend_from_slice(&self.window[..wn]);
            v.truncate(cap);
        }
        (Z_OK, v)
    }

    /// C: inflate.c:inflateSetDictionary
    pub fn set_dictionary(&mut self, dictionary: &[u8]) -> i32 {
        if self.wrap != 0 && self.mode != Mode::Dict {
            return Z_STREAM_ERROR;
        }
        // check for correct dictionary identifier
        if self.mode == Mode::Dict {
            let mut dictid = adler32_z(0, None);
            dictid = adler32_z(dictid, Some(dictionary));
            if dictid as u64 != self.check {
                return Z_DATA_ERROR;
            }
        }
        // copy dictionary to window using updatewindow(), which will amend the existing dictionary if appropriate
        self.updatewindow(dictionary, dictionary.len(), dictionary.len() as u32);
        self.havedict = 1;
        Z_OK
    }

    /// C: inflate.c:inflateGetHeader (the header is filled in as the stream is read; see `take_header`)
    pub fn get_header(&mut self, mut head: GzHeader) -> i32 {
        if (self.wrap & 2) == 0 {
            return Z_STREAM_ERROR;
        }
        head.done = 0;
        self.head = Some(head);
        Z_OK
    }

    /// The header registered with `get_header`, as filled in so far.
    pub fn header(&self) -> Option<&GzHeader> {
        self.head.as_ref()
    }

    /// Removes and returns the header registered with `get_header`.
    pub fn take_header(&mut self) -> Option<GzHeader> {
        self.head.take()
    }

    // C: inflate.c:syncsearch
    fn syncsearch(have: &mut u32, buf: &[u8]) -> u32 {
        let mut got = *have;
        let mut next = 0usize;
        while next < buf.len() && got < 4 {
            if buf[next] as u32 == if got < 2 { 0 } else { 0xff } {
                got += 1;
            } else if buf[next] != 0 {
                got = 0;
            } else {
                got = 4 - got;
            }
            next += 1;
        }
        *have = got;
        next as u32
    }

    /// C: inflate.c:inflateSync. Returns (ret, input bytes consumed).
    pub fn sync(&mut self, input: &[u8]) -> (i32, usize) {
        let input = &input[..input.len().min(u32::MAX as usize)];
        if input.is_empty() && self.bits < 8 {
            return (Z_BUF_ERROR, 0);
        }
        // if first time, start search in bit buffer
        if self.mode != Mode::Sync {
            self.mode = Mode::Sync;
            self.hold >>= self.bits & 7;
            self.bits -= self.bits & 7;
            let mut buf = [0u8; 8];
            let mut len = 0usize;
            while self.bits >= 8 {
                buf[len] = self.hold as u8;
                len += 1;
                self.hold >>= 8;
                self.bits -= 8;
            }
            self.have = 0;
            Self::syncsearch(&mut self.have, &buf[..len]);
        }
        // search available input
        let len = Self::syncsearch(&mut self.have, input);
        self.total_in += len as u64;
        // return no joy or set up to restart inflate() on a new block
        if self.have != 4 {
            return (Z_DATA_ERROR, len as usize);
        }
        if self.flags == -1 {
            self.wrap = 0; // if no header yet, treat as raw
        } else {
            self.wrap &= !4; // no point in computing a check value now
        }
        let flags = self.flags;
        let (tin, tout) = (self.total_in, self.total_out);
        self.reset();
        self.total_in = tin;
        self.total_out = tout;
        self.flags = flags;
        self.mode = Mode::Type;
        (Z_OK, len as usize)
    }

    /// C: inflate.c:inflateSyncPoint
    pub fn sync_point(&mut self) -> i32 {
        (self.mode == Mode::Stored && self.bits == 0) as i32
    }

    /// C: inflate.c:inflateCopy
    pub fn copy(&mut self) -> Result<Inflater, i32> {
        Ok(self.clone())
    }

    /// C: inflate.c:inflateValidate
    pub fn validate(&mut self, check: i32) -> i32 {
        if check != 0 && self.wrap != 0 {
            self.wrap |= 4;
        } else {
            self.wrap &= !4;
        }
        Z_OK
    }

    /// C: inflate.c:inflateMark
    pub fn mark(&mut self) -> i64 {
        let tail: u32 = if self.mode == Mode::Copy {
            self.length
        } else if self.mode == Mode::Match {
            self.was.wrapping_sub(self.length)
        } else {
            0
        };
        (((self.back as i64 as u64) << 16) as i64).wrapping_add(tail as i64)
    }

    /// C: inflate.c:inflateCodesUsed
    pub fn codes_used(&mut self) -> u64 {
        self.next as u64
    }

    pub fn total_in(&self) -> u64 {
        self.total_in
    }
    pub fn total_out(&self) -> u64 {
        self.total_out
    }
    pub fn adler(&self) -> u64 {
        self.adler
    }
    pub fn data_type(&self) -> i32 {
        self.data_type
    }
    /// The C `strm->msg` (a static string such as "incorrect data check").
    pub fn msg(&self) -> Option<String> {
        self.msg.map(|s| s.to_string())
    }
}
