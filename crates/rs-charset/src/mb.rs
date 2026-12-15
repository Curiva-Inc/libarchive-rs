//! `mbrtowc` / `wcrtomb` of a glibc locale whose codeset is a single- or multi-byte charset
//! (KOI8-R, CP1251, IBM866, EUC-JP, SJIS, GBK, ...).
//!
//! glibc implements both functions through the locale charset's gconv step to/from its internal
//! UCS-4 form, so `wchar_t` holds the Unicode scalar value and the byte mapping is exactly the
//! `iconv` table of the charset; this module reuses those tables.

use crate::codec::{lookup_charset, Cs};
use crate::names;

/// Result of one `mbrtowc` step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MbDecode {
    /// A wide character and the number of bytes consumed (`0` for a NUL byte).
    Ok(u32, usize),
    /// `(size_t)-1` (EILSEQ) or `(size_t)-2` (incomplete sequence): libarchive treats both as a
    /// failed conversion.
    Invalid,
}

/// The multibyte charset of a process locale.
#[derive(Clone, Copy)]
pub struct MbLocale {
    cs: Cs,
}

impl std::fmt::Debug for MbLocale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MbLocale")
    }
}

impl MbLocale {
    /// The locale model for the codeset `name` (any spelling `iconv_open` accepts), or `None`
    /// when it is not a table-driven single/multi-byte charset of this crate.
    pub fn new(name: &str) -> Option<MbLocale> {
        let canon = names::resolve(name)?;
        let cs = lookup_charset(canon)?;
        match cs {
            Cs::Sbcs(_) | Cs::Mbcs { .. } => Some(MbLocale { cs }),
            _ => None,
        }
    }

    /// glibc `mbrtowc(&wc, s, s.len(), &zero_state)` for a non-empty `s`.
    pub fn mbrtowc(&self, s: &[u8]) -> MbDecode {
        if s[0] == 0 {
            return MbDecode::Ok(0, 0);
        }
        match self.cs {
            Cs::Sbcs(t) => match t.decode(s[0]) {
                Some(cp) => MbDecode::Ok(cp, 1),
                None => MbDecode::Invalid,
            },
            Cs::Mbcs { t, .. } => match t.decode(s) {
                Some(d) => MbDecode::Ok(d.cp, d.len),
                None => MbDecode::Invalid,
            },
            _ => MbDecode::Invalid,
        }
    }

    /// glibc `wcrtomb(out, wc, &zero_state)`; `None` is EILSEQ.
    pub fn wcrtomb(&self, wc: u32, out: &mut [u8; 8]) -> Option<usize> {
        match self.cs {
            Cs::Sbcs(t) => {
                let e = t.encode(wc)?;
                out[..e.len].copy_from_slice(&e.bytes[..e.len]);
                Some(e.len)
            }
            Cs::Mbcs { t, .. } => {
                let e = t.encode(wc)?;
                out[..e.len].copy_from_slice(&e.bytes[..e.len]);
                Some(e.len)
            }
            _ => None,
        }
    }
}
