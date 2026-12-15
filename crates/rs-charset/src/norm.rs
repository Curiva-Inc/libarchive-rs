//! Unicode normalization as `archive_string.c` implements it
//! (`archive_string_normalize_C` / `_D`), including its quirks.

use crate::flags::*;
use crate::tables::norm::*;
use crate::unicode::*;

const HC_SBASE: i64 = 0xAC00;
const HC_LBASE: i64 = 0x1100;
const HC_VBASE: i64 = 0x1161;
const HC_TBASE: i64 = 0x11A7;
const HC_LCOUNT: i64 = 19;
const HC_VCOUNT: i64 = 21;
const HC_TCOUNT: i64 = 28;
const HC_NCOUNT: i64 = HC_VCOUNT * HC_TCOUNT;
const HC_SCOUNT: i64 = HC_LCOUNT * HC_NCOUNT;

/// Maximum number of following decomposable characters.
const FDC_MAX: usize = 10;

type Parse = fn(&[u8]) -> (i32, u32);
type Unparse = fn(&mut Vec<u8>, u32);

fn is_decomposable_block(uc: u32) -> bool {
    (uc >> 8) <= 0x1D2 && DECOMPOSABLE_BLOCKS[(uc >> 8) as usize] != 0
}

/// Canonical combining class.
fn ccc(uc: u32) -> i32 {
    if uc > 0x1D244 {
        return 0;
    }
    let row = CCC_INDEX[(uc >> 8) as usize] as usize;
    let vi = CCC_VAL_INDEX_FLAT[row * 16 + ((uc >> 4) & 0x0F) as usize] as usize;
    CCC_VAL_FLAT[vi * 16 + (uc & 0x0F) as usize] as i32
}

fn get_nfc(uc: u32, uc2: u32) -> u32 {
    let (mut t, mut b) = (0i64, COMPOSITION.len() as i64 - 1);
    while b >= t {
        let m = ((t + b) / 2) as usize;
        let e = COMPOSITION[m];
        if e.0 < uc {
            t = m as i64 + 1;
        } else if e.0 > uc {
            b = m as i64 - 1;
        } else if e.1 < uc2 {
            t = m as i64 + 1;
        } else if e.1 > uc2 {
            b = m as i64 - 1;
        } else {
            return e.2;
        }
    }
    0
}

fn get_nfd(uc: u32) -> Option<(u32, u32)> {
    // These are not converted to NFD on Mac OS.
    if (0x2000..=0x2FFF).contains(&uc)
        || (0xF900..=0xFAFF).contains(&uc)
        || (0x2F800..=0x2FAFF).contains(&uc)
    {
        return None;
    }
    if uc == 0x1109A || uc == 0x1109C || uc == 0x110AB {
        return None;
    }
    let (mut t, mut b) = (0i64, DECOMPOSITION.len() as i64 - 1);
    while b >= t {
        let m = ((t + b) / 2) as usize;
        let e = DECOMPOSITION[m];
        if e.0 < uc {
            t = m as i64 + 1;
        } else if e.0 > uc {
            b = m as i64 - 1;
        } else {
            return Some((e.1, e.2));
        }
    }
    None
}

/// Parser/writer pair chosen exactly as the C normalizers do.
fn setup(flag: u32) -> (Parse, Unparse) {
    let unparse: Unparse = if flag & SCONV_TO_UTF16BE != 0 {
        unicode_to_utf16be
    } else if flag & SCONV_TO_UTF16LE != 0 {
        unicode_to_utf16le
    } else if flag & SCONV_TO_UTF8 != 0 {
        unicode_to_utf8
    } else if flag & SCONV_FROM_UTF16BE != 0 {
        // Output goes to iconv next: keep the source encoding.
        unicode_to_utf16be
    } else if flag & SCONV_FROM_UTF16LE != 0 {
        unicode_to_utf16le
    } else {
        unicode_to_utf8
    };
    let parse: Parse = if flag & SCONV_FROM_UTF16BE != 0 {
        utf16be_to_unicode
    } else if flag & SCONV_FROM_UTF16LE != 0 {
        utf16le_to_unicode
    } else {
        cesu8_to_unicode
    };
    (parse, unparse)
}

/// C: `archive_string_normalize_C`. Appends to `out`; `-1` when any invalid
/// sequence was replaced.
pub(crate) fn normalize_c(out: &mut Vec<u8>, input: &[u8], flag: u32) -> i32 {
    let (parse, unparse) = setup(flag);
    let mut s = 0usize;
    let mut ret = 0;
    loop {
        let (n, mut uc) = parse(&input[s..]);
        if n == 0 {
            break;
        }
        if n < 0 {
            // Use a replaced unicode character.
            unparse(out, uc);
            s += (-n) as usize;
            ret = -1;
            continue;
        }
        s += n as usize;
        // Read second code point.
        let mut n2;
        loop {
            let (n2_, uc2) = parse(&input[s..]);
            n2 = n2_;
            if n2 <= 0 {
                break;
            }
            s += n2 as usize;
            // If the second code point is out of decomposable code points,
            // finding compositions is unneeded.
            if !is_decomposable_block(uc2) {
                unparse(out, uc);
                uc = uc2;
                continue;
            }
            let lindex = uc as i64 - HC_LBASE;
            let sindex = uc as i64 - HC_SBASE;
            if (0..HC_LCOUNT).contains(&lindex) {
                // Hangul composition 1: L and V.
                let vindex = uc2 as i64 - HC_VBASE;
                if (0..HC_VCOUNT).contains(&vindex) {
                    uc = (HC_SBASE + (lindex * HC_VCOUNT + vindex) * HC_TCOUNT) as u32;
                } else {
                    unparse(out, uc);
                    uc = uc2;
                }
                continue;
            } else if (0..HC_SCOUNT).contains(&sindex) && sindex % HC_TCOUNT == 0 {
                // Hangul composition 2: LV and T.
                let tindex = uc2 as i64 - HC_TBASE;
                if 0 < tindex && tindex < HC_TCOUNT {
                    uc = uc.wrapping_add(tindex as u32);
                } else {
                    unparse(out, uc);
                    uc = uc2;
                }
                continue;
            }
            let nfc = get_nfc(uc, uc2);
            if nfc != 0 {
                uc = nfc;
                continue;
            }
            let mut cl = ccc(uc2);
            if cl == 0 {
                // Clearly 'uc2' is not a decomposable code.
                unparse(out, uc);
                uc = uc2;
                continue;
            }

            // Collect following decomposable code points.
            let mut ucx = [0u32; FDC_MAX];
            let mut ccx = [0i32; FDC_MAX];
            let mut cx = 0i32;
            let mut nx: i32 = 0;
            let mut ucx_size: usize;
            ucx[0] = uc2;
            ccx[0] = cl;

            macro_rules! collect_cps {
                ($start:expr) => {{
                    let mut i = $start;
                    while i < FDC_MAX {
                        let (nx_, u) = parse(&input[s..]);
                        nx = nx_;
                        ucx[i] = u;
                        if nx <= 0 {
                            break;
                        }
                        cx = ccc(ucx[i]);
                        if cl >= cx && cl != 228 && cx != 228 {
                            break;
                        }
                        s += nx as usize;
                        cl = cx;
                        ccx[i] = cx;
                        i += 1;
                    }
                    if i >= FDC_MAX {
                        ret = -1;
                        ucx_size = FDC_MAX;
                    } else {
                        ucx_size = i;
                    }
                }};
            }
            collect_cps!(1);

            // Find a composed code in the collected code points.
            let mut i = 1usize;
            while i < ucx_size {
                let nfc = get_nfc(uc, ucx[i]);
                if nfc == 0 {
                    i += 1;
                    continue;
                }
                uc = nfc;
                // Remove ucx[i] by shifting following code points.
                let mut j = i;
                while j + 1 < ucx_size {
                    ucx[j] = ucx[j + 1];
                    ccx[j] = ccx[j + 1];
                    j += 1;
                }
                ucx_size -= 1;
                // Collect following code points blocked by the removed one.
                if ucx_size > 0 && i == ucx_size && nx > 0 && cx == cl {
                    cl = ccx[ucx_size - 1];
                    collect_cps!(ucx_size);
                }
                i = 0;
            }

            // Apparently the current code points are not decomposed
            // characters or already composed.
            unparse(out, uc);
            for &u in ucx.iter().take(ucx_size) {
                unparse(out, u);
            }

            // Flush out remaining canonical combining characters.
            if nx > 0 && cx == cl && s < input.len() {
                loop {
                    let (nx_, u0) = parse(&input[s..]);
                    nx = nx_;
                    if nx <= 0 {
                        break;
                    }
                    cx = ccc(u0);
                    if cl > cx {
                        break;
                    }
                    s += nx as usize;
                    cl = cx;
                    unparse(out, u0);
                }
            }
            break;
        }
        if n2 < 0 {
            unparse(out, uc);
            // The second code point was replaced; use that character.
            let (_, uc2) = parse(&input[s..]);
            unparse(out, uc2);
            s += (-n2) as usize;
            ret = -1;
            continue;
        } else if n2 == 0 {
            unparse(out, uc);
            break;
        }
    }
    ret
}

/// C: `archive_string_normalize_D`.
pub(crate) fn normalize_d(out: &mut Vec<u8>, input: &[u8], flag: u32) -> i32 {
    let (parse, unparse) = setup(flag);
    let mut s = 0usize;
    let mut ret = 0;
    let (mut n, mut uc) = parse(&input[s..]);
    while n != 0 {
        // check_first_code:
        if n < 0 {
            unparse(out, uc);
            s += (-n) as usize;
            ret = -1;
            let (n_, uc_) = parse(&input[s..]);
            n = n_;
            uc = uc_;
            continue;
        }
        s += n as usize;

        // Hangul decomposition.
        let sindex = uc as i64 - HC_SBASE;
        if (0..HC_SCOUNT).contains(&sindex) {
            let l = HC_LBASE + sindex / HC_NCOUNT;
            let v = HC_VBASE + (sindex % HC_NCOUNT) / HC_TCOUNT;
            let t = HC_TBASE + sindex % HC_TCOUNT;
            unparse(out, l as u32);
            unparse(out, v as u32);
            if t != HC_TBASE {
                unparse(out, t as u32);
            }
            let (n_, uc_) = parse(&input[s..]);
            n = n_;
            uc = uc_;
            continue;
        }
        if is_decomposable_block(uc) && ccc(uc) != 0 {
            unparse(out, uc);
            let (n_, uc_) = parse(&input[s..]);
            n = n_;
            uc = uc_;
            continue;
        }

        let mut fdc: [(u32, i32); FDC_MAX] = [(0, 0); FDC_MAX];
        let mut fdi = 0usize;
        while fdi < FDC_MAX {
            let Some((cp1, cp2)) = get_nfd(uc) else { break };
            let mut k = fdi;
            while k > 0 {
                fdc[k] = fdc[k - 1];
                k -= 1;
            }
            fdc[0] = (cp2, ccc(cp2));
            fdi += 1;
            uc = cp1;
        }
        // The C loop tests get_nfd() before `fdi < FDC_MAX`; when fdi has
        // reached FDC_MAX the test still runs but its side effects are
        // unobservable, so the order above is equivalent.

        // Read following code points.
        let mut n2;
        let mut uc2;
        loop {
            let (n2_, uc2_) = parse(&input[s..]);
            n2 = n2_;
            uc2 = uc2_;
            if n2 <= 0 {
                break;
            }
            let c = ccc(uc2);
            if c == 0 || fdi >= FDC_MAX {
                break;
            }
            s += n2 as usize;
            let mut j = 0;
            while j < fdi {
                if fdc[j].1 > c {
                    break;
                }
                j += 1;
            }
            if j < fdi {
                let mut k = fdi;
                while k > j {
                    fdc[k] = fdc[k - 1];
                    k -= 1;
                }
                fdc[j] = (uc2, c);
            } else {
                fdc[fdi] = (uc2, c);
            }
            fdi += 1;
        }

        unparse(out, uc);
        for f in fdc.iter().take(fdi) {
            unparse(out, f.0);
        }

        if n2 == 0 {
            break;
        }
        uc = uc2;
        n = n2;
    }
    ret
}
