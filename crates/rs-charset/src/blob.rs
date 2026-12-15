//! Readers for the generated, checked-in table blobs (`src/tables/*.bin`).
//!
//! The blobs are produced by `crates/rs-charset/gen` from glibc `iconv`; all
//! integers are little endian. This module is self-contained (no crate
//! dependencies) so the generator can `#[path]`-include it to verify what it
//! wrote.

/// "No mapping" marker in 16-bit table cells.
pub const NONE16: u16 = 0xFFFF;
/// Decode cell: the cell value lives in the `ext` list (code points above
/// U+FFFF, or one byte sequence producing two code points).
pub const DEC_EXT: u16 = 0xFFFE;
/// Decode cell: first byte of a 3-byte (EUC-JP 0x8F) or 4-byte (GB18030)
/// sequence; resolved by the extra tables.
pub const DEC_MORE: u16 = 0xFFFD;
/// Decode cell in `single`: lead byte of a 2-byte sequence.
pub const DEC_LEAD: u16 = 0xFFFC;

#[inline]
fn u16at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn u32at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Two-stage code point -> 16-bit code table.
///
/// Layout: `n_index u32, n_pages u32, index[n_index] u16, pages[n_pages][256] u16`.
/// Page number 0 means "empty page"; page `k >= 1` is stored at slot `k - 1`.
#[derive(Clone, Copy)]
pub struct EncTab {
    idx: &'static [u8],
    pages: &'static [u8],
    n_index: usize,
}

impl EncTab {
    /// Parse the section at the start of `b`; returns it and its byte length.
    pub fn parse(b: &'static [u8]) -> (EncTab, usize) {
        let n_index = u32at(b, 0) as usize;
        let n_pages = u32at(b, 4) as usize;
        let idx_end = 8 + n_index * 2;
        let end = idx_end + n_pages * 512;
        (
            EncTab {
                idx: &b[8..idx_end],
                pages: &b[idx_end..end],
                n_index,
            },
            end,
        )
    }

    /// Look up `cp`.
    #[inline]
    pub fn get(&self, cp: u32) -> Option<u16> {
        let hi = (cp >> 8) as usize;
        if hi >= self.n_index {
            return None;
        }
        let p = u16at(self.idx, hi * 2) as usize;
        if p == 0 {
            return None;
        }
        let v = u16at(self.pages, ((p - 1) * 256 + (cp & 0xff) as usize) * 2);
        if v == NONE16 {
            None
        } else {
            Some(v)
        }
    }
}

/// A single-byte charset.
///
/// Layout: `dec[256] u16`, `cand[32]` bitmap, `n_comp u32`,
/// `comp[n_comp] {held u16, next u8, hold u8, cp u16}` sorted by `(held, next)`,
/// `n_long u32`, `long[n_long] {cp u32, b[3], 0}` sorted by `cp` (three-byte
/// encodings), then an [`EncTab`] whose codes are one byte, or two bytes as
/// `b1 << 8 | b2`.
///
/// `cand`/`comp` model glibc's CP1255/CP1258 decoders, which hold a base
/// character back until the next one shows whether they combine: a candidate
/// byte's character is held; a held cp followed by byte `next` becomes `cp`
/// (held again when `hold` is set, emitted otherwise); anything else emits the
/// held character first.
#[derive(Clone, Copy)]
pub struct Sbcs {
    dec: &'static [u8],
    cand: &'static [u8],
    n_comp: usize,
    comp: &'static [u8],
    n_long: usize,
    long: &'static [u8],
    enc: EncTab,
}

/// Bytes produced by encoding one code point in a single-byte charset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbEnc {
    pub bytes: [u8; 3],
    pub len: usize,
}

impl Sbcs {
    pub fn parse(b: &'static [u8]) -> Sbcs {
        let n_comp = u32at(b, 544) as usize;
        let comp = &b[548..548 + n_comp * 6];
        let o = 548 + n_comp * 6;
        let n_long = u32at(b, o) as usize;
        let long = &b[o + 4..o + 4 + n_long * 8];
        let (enc, _) = EncTab::parse(&b[o + 4 + n_long * 8..]);
        Sbcs {
            dec: &b[..512],
            cand: &b[512..544],
            n_comp,
            comp,
            n_long,
            long,
            enc,
        }
    }

    /// True when decoding `byte` holds its character back (see type docs).
    #[inline]
    pub fn is_candidate(&self, byte: u8) -> bool {
        self.cand[byte as usize / 8] >> (byte % 8) & 1 != 0
    }

    /// Number of composition entries.
    pub fn n_comp(&self) -> usize {
        self.n_comp
    }

    /// Composition of the held-back character `held` followed by byte `next`:
    /// `(result cp, held back again)`.
    pub fn compose(&self, held: u32, next: u8) -> Option<(u32, bool)> {
        let key = held << 8 | next as u32;
        let (mut lo, mut hi) = (0usize, self.n_comp);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let k = (u16at(self.comp, mid * 6) as u32) << 8 | self.comp[mid * 6 + 2] as u32;
            if k < key {
                lo = mid + 1;
            } else if k > key {
                hi = mid;
            } else {
                return Some((
                    u16at(self.comp, mid * 6 + 4) as u32,
                    self.comp[mid * 6 + 3] != 0,
                ));
            }
        }
        None
    }

    /// Byte -> code point.
    #[inline]
    pub fn decode(&self, byte: u8) -> Option<u32> {
        let v = u16at(self.dec, byte as usize * 2);
        if v == NONE16 {
            None
        } else {
            Some(v as u32)
        }
    }

    /// Code point -> bytes (one to three).
    pub fn encode(&self, cp: u32) -> Option<SbEnc> {
        if let Some(c) = self.enc.get(cp) {
            return Some(if c < 0x100 {
                SbEnc {
                    bytes: [c as u8, 0, 0],
                    len: 1,
                }
            } else {
                SbEnc {
                    bytes: [(c >> 8) as u8, c as u8, 0],
                    len: 2,
                }
            });
        }
        let (mut lo, mut hi) = (0usize, self.n_long);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let k = u32at(self.long, mid * 8);
            if k < cp {
                lo = mid + 1;
            } else if k > cp {
                hi = mid;
            } else {
                let o = mid * 8 + 4;
                return Some(SbEnc {
                    bytes: [self.long[o], self.long[o + 1], self.long[o + 2]],
                    len: 3,
                });
            }
        }
        None
    }
}

/// Result of decoding one multibyte sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MbDec {
    /// First code point.
    pub cp: u32,
    /// Second code point (0 when the sequence maps to one character).
    pub cp2: u32,
    /// Bytes consumed.
    pub len: usize,
}

/// Bytes produced by encoding one code point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MbEnc {
    pub bytes: [u8; 4],
    pub len: usize,
}

pub const FLAG_EUC_TRIPLE: u32 = 1;
pub const FLAG_GB4: u32 = 2;

/// A multibyte (lead/trail) charset: 1- and 2-byte tables plus optional
/// EUC-JP 3-byte (0x8F) and GB18030 4-byte forms.
///
/// Layout (header is 10 little endian u32):
/// `magic 'MBC1', flags, tlo, thi, n_rows, n_ext, n_gb, tri_lo, tri_hi, _pad`,
/// then `single[256] u16`, `lead_idx[256] u8` (row number + 1, 0 = not a lead),
/// `rows[n_rows][thi-tlo+1] u16`, `ext[n_ext] {key,cp1,cp2} u32` sorted by key,
/// `gb_dec[n_gb] {lin,len,cp}`, `gb_enc[n_gb] {cp,len,lin}`,
/// `tri[(tri_hi-tri_lo+1)^2] u16`, then an [`EncTab`].
#[derive(Clone, Copy)]
pub struct Mbcs {
    flags: u32,
    tlo: usize,
    thi: usize,
    n_ext: usize,
    n_gb: usize,
    tri_lo: usize,
    tri_hi: usize,
    single: &'static [u8],
    lead_idx: &'static [u8],
    rows: &'static [u8],
    ext: &'static [u8],
    gb_dec: &'static [u8],
    gb_enc: &'static [u8],
    tri: &'static [u8],
    enc: EncTab,
}

impl Mbcs {
    pub fn parse(b: &'static [u8]) -> Mbcs {
        assert_eq!(&b[..4], b"MBC1");
        let flags = u32at(b, 4);
        let tlo = u32at(b, 8) as usize;
        let thi = u32at(b, 12) as usize;
        let n_rows = u32at(b, 16) as usize;
        let n_ext = u32at(b, 20) as usize;
        let n_gb = u32at(b, 24) as usize;
        let tri_lo = u32at(b, 28) as usize;
        let tri_hi = u32at(b, 32) as usize;
        let mut off = 40;
        let single = &b[off..off + 512];
        off += 512;
        let lead_idx = &b[off..off + 256];
        off += 256;
        let rowlen = if thi >= tlo { thi - tlo + 1 } else { 0 };
        let rows = &b[off..off + n_rows * rowlen * 2];
        off += rows.len();
        let ext = &b[off..off + n_ext * 12];
        off += ext.len();
        let gb_dec = &b[off..off + n_gb * 12];
        off += gb_dec.len();
        let gb_enc = &b[off..off + n_gb * 12];
        off += gb_enc.len();
        let tri_n = if tri_hi >= tri_lo && flags & FLAG_EUC_TRIPLE != 0 {
            let w = tri_hi - tri_lo + 1;
            w * w
        } else {
            0
        };
        let tri = &b[off..off + tri_n * 2];
        off += tri.len();
        let (enc, _) = EncTab::parse(&b[off..]);
        Mbcs {
            flags,
            tlo,
            thi,
            n_ext,
            n_gb,
            tri_lo,
            tri_hi,
            single,
            lead_idx,
            rows,
            ext,
            gb_dec,
            gb_enc,
            tri,
            enc,
        }
    }

    fn ext_get(&self, key: u32) -> Option<(u32, u32)> {
        let (mut lo, mut hi) = (0usize, self.n_ext);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let k = u32at(self.ext, mid * 12);
            if k < key {
                lo = mid + 1;
            } else if k > key {
                hi = mid;
            } else {
                return Some((u32at(self.ext, mid * 12 + 4), u32at(self.ext, mid * 12 + 8)));
            }
        }
        None
    }

    fn gb_lin(b: &[u8]) -> Option<u32> {
        if !(0x81..=0xFE).contains(&b[0])
            || !(0x30..=0x39).contains(&b[1])
            || !(0x81..=0xFE).contains(&b[2])
            || !(0x30..=0x39).contains(&b[3])
        {
            return None;
        }
        Some(
            (((b[0] as u32 - 0x81) * 10 + (b[1] as u32 - 0x30)) * 126 + (b[2] as u32 - 0x81)) * 10
                + (b[3] as u32 - 0x30),
        )
    }

    /// Decode the sequence at the start of `s`. `None` means the bytes at the
    /// start are not a complete valid sequence (invalid or truncated).
    pub fn decode(&self, s: &[u8]) -> Option<MbDec> {
        let b1 = *s.first()?;
        let v = u16at(self.single, b1 as usize * 2);
        match v {
            NONE16 => return None,
            DEC_EXT => {
                let (cp, cp2) = self.ext_get(b1 as u32)?;
                return Some(MbDec { cp, cp2, len: 1 });
            }
            DEC_MORE => {
                // EUC-JP 0x8F three byte form.
                if self.flags & FLAG_EUC_TRIPLE == 0 || s.len() < 3 {
                    return None;
                }
                let (b2, b3) = (s[1] as usize, s[2] as usize);
                if b2 < self.tri_lo || b2 > self.tri_hi || b3 < self.tri_lo || b3 > self.tri_hi {
                    return None;
                }
                let w = self.tri_hi - self.tri_lo + 1;
                let c = u16at(self.tri, ((b2 - self.tri_lo) * w + (b3 - self.tri_lo)) * 2);
                if c == NONE16 {
                    return None;
                }
                return Some(MbDec {
                    cp: c as u32,
                    cp2: 0,
                    len: 3,
                });
            }
            DEC_LEAD => {} // lead byte, continue below
            cp => {
                return Some(MbDec {
                    cp: cp as u32,
                    cp2: 0,
                    len: 1,
                })
            }
        }
        let row = self.lead_idx[b1 as usize] as usize;
        if row == 0 || s.len() < 2 {
            return None;
        }
        let b2 = s[1] as usize;
        if b2 < self.tlo || b2 > self.thi {
            return None;
        }
        let rowlen = self.thi - self.tlo + 1;
        let c = u16at(self.rows, ((row - 1) * rowlen + (b2 - self.tlo)) * 2);
        match c {
            NONE16 => None,
            DEC_EXT => {
                let (cp, cp2) = self.ext_get((b1 as u32) << 8 | b2 as u32)?;
                Some(MbDec { cp, cp2, len: 2 })
            }
            DEC_MORE => {
                // GB18030 four byte form.
                if self.flags & FLAG_GB4 == 0 || s.len() < 4 {
                    return None;
                }
                let lin = Self::gb_lin(&s[..4])?;
                let (mut lo, mut hi) = (0usize, self.n_gb);
                while lo < hi {
                    let mid = (lo + hi) / 2;
                    let start = u32at(self.gb_dec, mid * 12);
                    let len = u32at(self.gb_dec, mid * 12 + 4);
                    if lin < start {
                        hi = mid;
                    } else if lin >= start + len {
                        lo = mid + 1;
                    } else {
                        let cp = u32at(self.gb_dec, mid * 12 + 8) + (lin - start);
                        return Some(MbDec { cp, cp2: 0, len: 4 });
                    }
                }
                None
            }
            cp => Some(MbDec {
                cp: cp as u32,
                cp2: 0,
                len: 2,
            }),
        }
    }

    /// Encode one code point.
    pub fn encode(&self, cp: u32) -> Option<MbEnc> {
        if let Some(c) = self.enc.get(cp) {
            let c = c as u32;
            return Some(if c < 0x100 {
                MbEnc {
                    bytes: [c as u8, 0, 0, 0],
                    len: 1,
                }
            } else if c < 0x8000 {
                // EUC-JP JIS X 0212: 0x8F + (c | 0x8080).
                MbEnc {
                    bytes: [0x8F, (c >> 8) as u8 | 0x80, c as u8 | 0x80, 0],
                    len: 3,
                }
            } else {
                MbEnc {
                    bytes: [(c >> 8) as u8, c as u8, 0, 0],
                    len: 2,
                }
            });
        }
        if self.flags & FLAG_GB4 != 0 {
            let (mut lo, mut hi) = (0usize, self.n_gb);
            while lo < hi {
                let mid = (lo + hi) / 2;
                let start = u32at(self.gb_enc, mid * 12);
                let len = u32at(self.gb_enc, mid * 12 + 4);
                if cp < start {
                    hi = mid;
                } else if cp >= start + len {
                    lo = mid + 1;
                } else {
                    let mut lin = u32at(self.gb_enc, mid * 12 + 8) + (cp - start);
                    let b4 = (lin % 10) as u8 + 0x30;
                    lin /= 10;
                    let b3 = (lin % 126) as u8 + 0x81;
                    lin /= 126;
                    let b2 = (lin % 10) as u8 + 0x30;
                    lin /= 10;
                    let b1 = lin as u8 + 0x81;
                    return Some(MbEnc {
                        bytes: [b1, b2, b3, b4],
                        len: 4,
                    });
                }
            }
        }
        None
    }
}
