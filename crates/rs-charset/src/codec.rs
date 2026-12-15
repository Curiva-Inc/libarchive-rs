//! The "iconv" layer: converts between two charsets one character at a time
//! with glibc's observable behaviour (which input is rejected, where an
//! error is reported, which state survives between calls).
//!
//! libarchive only distinguishes "converted everything" from "stopped at
//! offset N" (`EILSEQ` and `EINVAL` are handled identically), so [`Ctx::run`]
//! reports exactly that.

use crate::blob::{Mbcs, Sbcs};
use crate::names;
use crate::tables::catalog::{MBCS, SBCS};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Endian {
    Le,
    Be,
    /// Byte order decided by a BOM on the first call (default little).
    Bom,
}

#[derive(Clone, Copy)]
pub(crate) enum Cs {
    Utf8,
    Utf16(Endian),
    Utf32(Endian),
    Ucs2(Endian),
    /// `true` = big endian.
    Ucs4(bool),
    Sbcs(Sbcs),
    Mbcs {
        t: Mbcs,
        hkscs: bool,
    },
}

pub(crate) fn lookup_charset(name: &str) -> Option<Cs> {
    let canon = names::resolve(name)?;
    Some(match canon {
        "UTF-8" => Cs::Utf8,
        "UTF-16" => Cs::Utf16(Endian::Bom),
        "UTF-16LE" => Cs::Utf16(Endian::Le),
        "UTF-16BE" => Cs::Utf16(Endian::Be),
        "UTF-32" => Cs::Utf32(Endian::Bom),
        "UTF-32LE" => Cs::Utf32(Endian::Le),
        "UTF-32BE" => Cs::Utf32(Endian::Be),
        "UCS-2" => Cs::Ucs2(Endian::Le),
        "UCS-2BE" => Cs::Ucs2(Endian::Be),
        "UCS-4" => Cs::Ucs4(true),
        "UCS-4LE" => Cs::Ucs4(false),
        _ => {
            if let Some((_, b)) = SBCS.iter().find(|(n, _)| *n == canon) {
                Cs::Sbcs(Sbcs::parse(b))
            } else if let Some((n, b)) = MBCS.iter().find(|(n, _)| *n == canon) {
                Cs::Mbcs {
                    t: Mbcs::parse(b),
                    hkscs: *n == "BIG5HKSCS",
                }
            } else {
                return None;
            }
        }
    })
}

/// One decoded input unit: `n` bytes consumed producing `nc` characters
/// (zero while a character is being held back).
struct Step {
    n: usize,
    cps: [u32; 2],
    nc: usize,
}

#[derive(Clone, Copy, Default)]
struct EncState {
    /// BIG5-HKSCS: code of a held U+00CA / U+00EA awaiting a combining mark.
    hk_held: u16,
}

/// A glibc-style conversion descriptor (`iconv_t`).
pub(crate) struct Ctx {
    from: Cs,
    to: Cs,
    /// Resolved byte order for `Endian::Bom` sources (glibc keeps this in
    /// `__flags`, so it is not rolled back with the conversion state).
    endian: Option<Endian>,
    /// Character held back by CP1255/CP1258 style decoders (the part of the
    /// conversion state glibc saves and restores).
    held: Option<u32>,
    /// BIG5-HKSCS decoder: second character of a two-character code whose
    /// first character was written but whose second could not be (glibc's
    /// `lasttwo`, kept in the conversion state and retried on every later call).
    pending: Option<u32>,
    enc: EncState,
    /// Number of `iconv()` calls so far (glibc's invocation counter).
    calls: u64,
    /// Invocation counter of the encoding step (BOM emission).
    enc_calls: u64,
    /// Source is UHC (CP949): see [`Dec::BadConsumed`].
    uhc_quirk: bool,
}

fn rd16(s: &[u8], be: bool) -> u32 {
    if be {
        u16::from_be_bytes([s[0], s[1]]) as u32
    } else {
        u16::from_le_bytes([s[0], s[1]]) as u32
    }
}

fn rd32(s: &[u8], be: bool) -> u32 {
    let a = [s[0], s[1], s[2], s[3]];
    if be {
        u32::from_be_bytes(a)
    } else {
        u32::from_le_bytes(a)
    }
}

fn wr16(out: &mut Vec<u8>, v: u32, be: bool) {
    let b = (v as u16).to_be_bytes();
    if be {
        out.extend_from_slice(&b);
    } else {
        out.extend_from_slice(&[b[1], b[0]]);
    }
}

fn wr32(out: &mut Vec<u8>, v: u32, be: bool) {
    if be {
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

/// glibc's strict UTF-8 decoder: no overlongs, no surrogates, nothing above
/// U+10FFFF; truncated sequences are errors too.
fn utf8_decode(s: &[u8]) -> Option<(u32, usize)> {
    utf8_decode_with(s, false)
}

/// `lax` mirrors glibc's UTF-8 -> internal step, which accepts four-byte
/// sequences up to U+1FFFFF (the encoder then decides whether it can store
/// them: UCS-4 and UTF-8 can, UTF-16/32 and the legacy charsets cannot).
fn utf8_decode_with(s: &[u8], lax: bool) -> Option<(u32, usize)> {
    let b0 = s[0];
    match b0 {
        0x00..=0x7F => Some((b0 as u32, 1)),
        0xC2..=0xDF => {
            let b1 = *s.get(1)?;
            if b1 & 0xC0 != 0x80 {
                return None;
            }
            Some((((b0 as u32 & 0x1F) << 6) | (b1 as u32 & 0x3F), 2))
        }
        0xE0..=0xEF => {
            let (b1, b2) = (*s.get(1)?, *s.get(2)?);
            if b1 & 0xC0 != 0x80 || b2 & 0xC0 != 0x80 {
                return None;
            }
            let cp = ((b0 as u32 & 0x0F) << 12) | ((b1 as u32 & 0x3F) << 6) | (b2 as u32 & 0x3F);
            if cp < 0x800 || (0xD800..0xE000).contains(&cp) {
                return None;
            }
            Some((cp, 3))
        }
        0xF0..=0xF7 if lax || b0 <= 0xF4 => {
            let (b1, b2, b3) = (*s.get(1)?, *s.get(2)?, *s.get(3)?);
            if b1 & 0xC0 != 0x80 || b2 & 0xC0 != 0x80 || b3 & 0xC0 != 0x80 {
                return None;
            }
            let cp = ((b0 as u32 & 0x07) << 18)
                | ((b1 as u32 & 0x3F) << 12)
                | ((b2 as u32 & 0x3F) << 6)
                | (b3 as u32 & 0x3F);
            if !(0x10000..=if lax { 0x1F_FFFF } else { 0x10FFFF }).contains(&cp) {
                return None;
            }
            Some((cp, 4))
        }
        0xF8..=0xFD if lax => {
            // glibc also decodes the historical 5- and 6-byte forms.
            let n = if b0 <= 0xFB { 5 } else { 6 };
            let mut cp = (b0 as u32) & (0x7F >> n);
            for i in 1..n {
                let b = *s.get(i)?;
                if b & 0xC0 != 0x80 {
                    return None;
                }
                cp = (cp << 6) | (b as u32 & 0x3F);
            }
            if cp < if n == 5 { 0x20_0000 } else { 0x400_0000 } {
                return None;
            }
            Some((cp, n))
        }
        _ => None,
    }
}

fn utf8_encode(out: &mut Vec<u8>, cp: u32) -> bool {
    if (0xD800..0xE000).contains(&cp) || cp > 0x7FFF_FFFF {
        return false;
    }
    if cp < 0x80 {
        out.push(cp as u8);
    } else if cp < 0x800 {
        out.extend_from_slice(&[0xC0 | (cp >> 6) as u8, 0x80 | (cp & 0x3F) as u8]);
    } else if cp < 0x10000 {
        out.extend_from_slice(&[
            0xE0 | (cp >> 12) as u8,
            0x80 | ((cp >> 6) & 0x3F) as u8,
            0x80 | (cp & 0x3F) as u8,
        ]);
    } else if cp < 0x20_0000 {
        out.extend_from_slice(&[
            0xF0 | (cp >> 18) as u8,
            0x80 | ((cp >> 12) & 0x3F) as u8,
            0x80 | ((cp >> 6) & 0x3F) as u8,
            0x80 | (cp & 0x3F) as u8,
        ]);
    } else if cp < 0x400_0000 {
        out.extend_from_slice(&[
            0xF8 | (cp >> 24) as u8,
            0x80 | ((cp >> 18) & 0x3F) as u8,
            0x80 | ((cp >> 12) & 0x3F) as u8,
            0x80 | ((cp >> 6) & 0x3F) as u8,
            0x80 | (cp & 0x3F) as u8,
        ]);
    } else {
        out.extend_from_slice(&[
            0xFC | (cp >> 30) as u8,
            0x80 | ((cp >> 24) & 0x3F) as u8,
            0x80 | ((cp >> 18) & 0x3F) as u8,
            0x80 | ((cp >> 12) & 0x3F) as u8,
            0x80 | ((cp >> 6) & 0x3F) as u8,
            0x80 | (cp & 0x3F) as u8,
        ]);
    }
    true
}

/// glibc's table-driven encoders silently drop Unicode TAG characters
/// (`UNICODE_TAG_HANDLER`: U+E0000..U+E007F consume input, produce nothing).
fn is_tag(cp: u32) -> bool {
    cp >> 7 == 0xE0000 >> 7
}

impl Ctx {
    /// `iconv_open(to, from)`.
    pub(crate) fn open(to: &str, from: &str) -> Option<Ctx> {
        Some(Ctx {
            from: lookup_charset(from)?,
            to: lookup_charset(to)?,
            endian: None,
            held: None,
            pending: None,
            enc: EncState::default(),
            calls: 0,
            enc_calls: 0,
            uhc_quirk: names::resolve(from) == Some("UHC"),
        })
    }

    fn decode(&mut self, s: &[u8]) -> Option<Step> {
        let one = |cp: u32, n: usize| Step {
            n,
            cps: [cp, 0],
            nc: 1,
        };
        match self.from {
            Cs::Utf8 => utf8_decode_with(s, true).map(|(cp, n)| one(cp, n)),
            Cs::Utf16(e) | Cs::Ucs2(e) => {
                let ucs2 = matches!(self.from, Cs::Ucs2(_));
                let mut endian = e;
                if e == Endian::Bom {
                    endian = self.endian.unwrap_or(Endian::Le);
                }
                let be = endian == Endian::Be;
                if s.len() < 2 {
                    return None;
                }
                let u = rd16(s, be);
                if (0xD800..0xDC00).contains(&u) && !ucs2 {
                    if s.len() < 4 {
                        return None;
                    }
                    let u2 = rd16(&s[2..], be);
                    if !(0xDC00..0xE000).contains(&u2) {
                        return None;
                    }
                    return Some(one(0x10000 + ((u - 0xD800) << 10) + (u2 - 0xDC00), 4));
                }
                if (0xD800..0xE000).contains(&u) {
                    return None;
                }
                Some(one(u, 2))
            }
            Cs::Utf32(e) => {
                let mut endian = e;
                if e == Endian::Bom {
                    endian = self.endian.unwrap_or(Endian::Le);
                }
                if s.len() < 4 {
                    return None;
                }
                let u = rd32(s, endian == Endian::Be);
                if u > 0x10FFFF || (0xD800..0xE000).contains(&u) {
                    return None;
                }
                Some(one(u, 4))
            }
            Cs::Ucs4(be) => {
                if s.len() < 4 {
                    return None;
                }
                let u = rd32(s, be);
                if u > 0x7FFF_FFFF || (0xD800..0xE000).contains(&u) {
                    return None;
                }
                Some(one(u, 4))
            }
            Cs::Sbcs(sb) => {
                let b = s[0];
                let cp = sb.decode(b)?;
                let mut st = Step {
                    n: 1,
                    cps: [0; 2],
                    nc: 0,
                };
                let mut fresh = true;
                if let Some(h) = self.held {
                    if let Some((n, hold)) = sb.compose(h, b) {
                        if hold {
                            self.held = Some(n);
                        } else {
                            self.held = None;
                            st.cps[0] = n;
                            st.nc = 1;
                        }
                        return Some(st);
                    }
                    self.held = None;
                    st.cps[0] = h;
                    st.nc = 1;
                    fresh = false;
                }
                let _ = fresh;
                if sb.is_candidate(b) {
                    self.held = Some(cp);
                } else {
                    st.cps[st.nc] = cp;
                    st.nc += 1;
                }
                Some(st)
            }
            Cs::Mbcs { t, .. } => {
                let d = t.decode(s)?;
                Some(if d.cp2 != 0 {
                    Step {
                        n: d.len,
                        cps: [d.cp, d.cp2],
                        nc: 2,
                    }
                } else {
                    one(d.cp, d.len)
                })
            }
        }
    }

    fn encode(&mut self, cp: u32, out: &mut Vec<u8>) -> bool {
        match self.to {
            Cs::Utf8 => utf8_encode(out, cp),
            Cs::Utf16(e) | Cs::Ucs2(e) => {
                let ucs2 = matches!(self.to, Cs::Ucs2(_));
                let be = e == Endian::Be;
                if ucs2 && cp > 0xFFFF && is_tag(cp) {
                    return true; // dropped like the table-driven encoders do
                }
                if (0xD800..0xE000).contains(&cp) || cp > 0x10FFFF || (ucs2 && cp > 0xFFFF) {
                    return false;
                }
                if cp >= 0x10000 {
                    let c = cp - 0x10000;
                    wr16(out, 0xD800 + (c >> 10), be);
                    wr16(out, 0xDC00 + (c & 0x3FF), be);
                } else {
                    wr16(out, cp, be);
                }
                true
            }
            Cs::Utf32(e) => {
                if (0xD800..0xE000).contains(&cp) || cp > 0x10FFFF {
                    return false;
                }
                wr32(out, cp, e == Endian::Be);
                true
            }
            Cs::Ucs4(be) => {
                if (0xD800..0xE000).contains(&cp) || cp > 0x7FFF_FFFF {
                    return false;
                }
                wr32(out, cp, be);
                true
            }
            Cs::Sbcs(sb) => match sb.encode(cp) {
                Some(e) => {
                    out.extend_from_slice(&e.bytes[..e.len]);
                    true
                }
                None => is_tag(cp),
            },
            Cs::Mbcs { t, hkscs } => {
                if hkscs {
                    return self.encode_hkscs(&t, cp, out);
                }
                match t.encode(cp) {
                    Some(e) => {
                        out.extend_from_slice(&e.bytes[..e.len]);
                        true
                    }
                    None => is_tag(cp),
                }
            }
        }
    }

    /// BIG5-HKSCS encoder: U+00CA / U+00EA are held back in case a combining
    /// U+0304 / U+030C follows (glibc's `lasttwo`).
    fn encode_hkscs(&mut self, t: &Mbcs, cp: u32, out: &mut Vec<u8>) -> bool {
        let held = self.enc.hk_held;
        if held != 0 {
            self.enc.hk_held = 0;
            let combined = match (held, cp) {
                (0x8866, 0x0304) => Some(0x8862u16),
                (0x8866, 0x030C) => Some(0x8864),
                (0x88A7, 0x0304) => Some(0x88A3),
                (0x88A7, 0x030C) => Some(0x88A5),
                _ => None,
            };
            if let Some(c) = combined {
                out.extend_from_slice(&c.to_be_bytes());
                return true;
            }
            out.extend_from_slice(&held.to_be_bytes());
        }
        if cp == 0xCA || cp == 0xEA {
            self.enc.hk_held = if cp == 0xCA { 0x8866 } else { 0x88A7 };
            return true;
        }
        match t.encode(cp) {
            Some(e) => {
                out.extend_from_slice(&e.bytes[..e.len]);
                true
            }
            None => is_tag(cp),
        }
    }

    /// One `iconv()` call: convert as much of `input` as possible, appending
    /// to `out`. Returns the number of input bytes consumed and whether the
    /// conversion stopped on an error (invalid or incomplete input, or a
    /// character the target charset cannot represent) rather than finishing.
    pub(crate) fn run(&mut self, input: &[u8], out: &mut Vec<u8>) -> (usize, bool) {
        // glibc runs two gconv steps (source -> internal -> target), each with
        // its own invocation counter: `calls` belongs to the decoding step
        // (BOM sniffing), `enc_calls` to the encoding step (BOM emission).
        let mut pos = 0usize;
        let first = self.calls == 0;
        // glibc reports an unrepresentable character by re-running the
        // decoder with room for exactly the characters before it, so the
        // error position (and decoder state) is that after the last input
        // unit that produced output, not the start of the failing unit.
        // UTF-16 / UTF-32 sources sniff a BOM in the prologue of the first call.
        // Too short an input returns before the counter is touched.
        if first {
            let (need, e32) = match self.from {
                Cs::Utf16(Endian::Bom) => (2, false),
                Cs::Utf32(Endian::Bom) => (4, true),
                _ => (0, false),
            };
            if need > 0 {
                if input.len() < need {
                    return (0, true);
                }

                let v = if e32 {
                    u32::from_le_bytes([input[0], input[1], input[2], input[3]])
                } else {
                    u16::from_le_bytes([input[0], input[1]]) as u32
                };
                let (bom, bom_oe) = if e32 {
                    (0xFEFF, 0xFFFE_0000)
                } else {
                    (0xFEFF, 0xFFFE)
                };
                if v == bom {
                    self.endian = Some(Endian::Le);
                    pos = need;
                } else if v == bom_oe {
                    self.endian = Some(Endian::Be);
                    pos = need;
                }
            }
        }
        self.calls += 1;
        let mut ok = (pos, self.held);
        let mut chars_out = 0usize;
        while pos < input.len() {
            if self.uhc_quirk && input[pos..].starts_with(&[0xA2, 0xE8]) {
                return (pos + 2, true);
            }
            if let Some(p) = self.pending {
                if !self.encode(p, out) {
                    self.held = ok.1;
                    return (ok.0, true);
                }
                self.pending = None;
                chars_out += 1;
                ok = (pos, self.held);
                continue;
            }
            let saved = self.held;
            let Some(step) = self.decode(&input[pos..]) else {
                self.held = saved;
                return (pos, true);
            };
            if step.nc > 0 && self.enc_calls == 0 {
                // The encoding step announces itself with a BOM the first time
                // it is invoked, and keeps it even if it then fails.
                self.enc_calls = 1;
                match self.to {
                    Cs::Utf16(Endian::Bom) => out.extend_from_slice(&[0xFF, 0xFE]),
                    Cs::Utf32(Endian::Bom) => out.extend_from_slice(&[0xFF, 0xFE, 0, 0]),
                    _ => {}
                }
            }
            for i in 0..step.nc {
                if !self.encode(step.cps[i], out) {
                    if i == 1 && matches!(self.from, Cs::Mbcs { hkscs: true, .. }) {
                        // First character of a two-character code written:
                        // the input is consumed, the second is left pending.
                        self.pending = Some(step.cps[1]);
                        return (pos + step.n, true);
                    }
                    self.held = ok.1;
                    if chars_out + i == 0 {
                        // glibc: "If we haven't produced a single character
                        // decrement the invocation counter" (decoding step).
                        self.calls = self.calls.saturating_sub(1);
                    }
                    return (ok.0, true);
                }
            }
            pos += step.n;
            chars_out += step.nc;
            if step.nc > 0 {
                ok = (pos, self.held);
            }
        }
        (pos, false)
    }
}

/// Strict UTF-8 decode (glibc `mbrtowc`/iconv semantics) for sibling modules.
pub(crate) fn utf8_decode_pub(s: &[u8]) -> Option<(u32, usize)> {
    utf8_decode(s)
}
