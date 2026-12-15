// Port of zlib 1.3.1 inftrees.c / inftrees.h (Copyright (C) 1995-2024 Mark Adler; zlib licence, see LICENSE.zlib)
// plus the fixed tables of inffixed.h.

pub(crate) const MAXBITS: usize = 15;
pub(crate) const ENOUGH_LENS: u32 = 852;
pub(crate) const ENOUGH_DISTS: u32 = 592;
pub(crate) const ENOUGH: usize = (ENOUGH_LENS + ENOUGH_DISTS) as usize;

/// C: inftrees.h:code. `op`: operation, extra bits, table bits; `bits`: bits in this part of the code;
/// `val`: offset in table or code value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Code {
    pub op: u8,
    pub bits: u8,
    pub val: u16,
}

/// C: inftrees.h:codetype
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodeType {
    Codes,
    Lens,
    Dists,
}

const LBASE: [u16; 31] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258, 0, 0,
];
const LEXT: [u16; 31] = [
    16, 16, 16, 16, 16, 16, 16, 16, 17, 17, 17, 17, 18, 18, 18, 18, 19, 19, 19, 19, 20, 20, 20, 20,
    21, 21, 21, 21, 16, 203, 77,
];
const DBASE: [u16; 32] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 0, 0,
];
const DEXT: [u16; 32] = [
    16, 16, 16, 16, 17, 17, 18, 18, 19, 19, 20, 20, 21, 21, 22, 22, 23, 23, 24, 24, 25, 25, 26, 26,
    27, 27, 28, 28, 29, 29, 64, 64,
];

/// C: inftrees.c:inflate_table. `lens[..codes]` are the code lengths (each 0..=15, the caller guarantees it);
/// the table is written into `table` starting at `*next` (C: `*table`), which is advanced past it on success.
/// Returns 0 on success, -1 for an invalid code, +1 when ENOUGH isn't enough.
pub(crate) fn inflate_table(
    ty: CodeType,
    lens: &[u16],
    codes: usize,
    table: &mut [Code],
    next_off: &mut usize,
    bits: &mut u32,
    work: &mut [u16],
) -> i32 {
    let mut count = [0u16; MAXBITS + 1];
    let mut offs = [0u16; MAXBITS + 1];

    // accumulate lengths for codes (assumes lens[] all in 0..MAXBITS)
    for &l in &lens[..codes] {
        count[l as usize] += 1;
    }

    // bound code lengths, force root to be within code lengths
    let mut root = *bits;
    let mut max = MAXBITS as u32;
    while max >= 1 {
        if count[max as usize] != 0 {
            break;
        }
        max -= 1;
    }
    if root > max {
        root = max;
    }
    let base_off = *next_off;
    if max == 0 {
        // no symbols to code at all: make a table to force an error
        let here = Code {
            op: 64,
            bits: 1,
            val: 0,
        };
        table[base_off] = here;
        table[base_off + 1] = here;
        *next_off += 2;
        *bits = 1;
        return 0;
    }
    let mut min = 1u32;
    while min < max {
        if count[min as usize] != 0 {
            break;
        }
        min += 1;
    }
    if root < min {
        root = min;
    }

    // check for an over-subscribed or incomplete set of lengths
    let mut left: i32 = 1;
    for &cnt in count.iter().skip(1) {
        left <<= 1;
        left -= cnt as i32;
        if left < 0 {
            return -1; // over-subscribed
        }
    }
    if left > 0 && (ty == CodeType::Codes || max != 1) {
        return -1; // incomplete set
    }

    // generate offsets into symbol table for each length for sorting
    offs[1] = 0;
    for len in 1..MAXBITS {
        offs[len + 1] = offs[len] + count[len];
    }

    // sort symbols by length, by symbol order within each length
    for (sym, &l) in lens[..codes].iter().enumerate() {
        if l != 0 {
            work[offs[l as usize] as usize] = sym as u16;
            offs[l as usize] += 1;
        }
    }

    // set up for code type
    let (base, extra, matchv): (&[u16], &[u16], u32) = match ty {
        CodeType::Codes => (&[], &[], 20),
        CodeType::Lens => (&LBASE, &LEXT, 257),
        CodeType::Dists => (&DBASE, &DEXT, 0),
    };

    // initialize state for loop
    let mut huff: u32 = 0; // starting code
    let mut sym: usize = 0; // starting code symbol
    let mut len = min; // starting code length
    let mut next = base_off; // current table to fill in
    let mut curr = root; // current table index bits
    let mut drop = 0u32; // current bits to drop from code for index
    let mut low = u32::MAX; // trigger new sub-table when len > root
    let mut used = 1u32 << root; // use root table entries
    let mask = used - 1; // mask for comparing low

    // check available table space
    if (ty == CodeType::Lens && used > ENOUGH_LENS)
        || (ty == CodeType::Dists && used > ENOUGH_DISTS)
    {
        return 1;
    }

    // process all codes and make table entries
    loop {
        // create table entry
        let here_bits = (len - drop) as u8;
        let w = work[sym] as u32;
        let here = if w + 1 < matchv {
            Code {
                op: 0,
                bits: here_bits,
                val: w as u16,
            }
        } else if w >= matchv {
            Code {
                op: extra[(w - matchv) as usize] as u8,
                bits: here_bits,
                val: base[(w - matchv) as usize],
            }
        } else {
            Code {
                op: 32 + 64,
                bits: here_bits,
                val: 0,
            } // end of block
        };

        // replicate for those indices with low len bits equal to huff
        let incr = 1u32 << (len - drop);
        let mut fill = 1u32 << curr;
        min = fill; // save offset to next table
        loop {
            fill -= incr;
            table[next + (huff >> drop) as usize + fill as usize] = here;
            if fill == 0 {
                break;
            }
        }

        // backwards increment the len-bit code huff
        let mut incr = 1u32 << (len - 1);
        while huff & incr != 0 {
            incr >>= 1;
        }
        if incr != 0 {
            huff &= incr - 1;
            huff += incr;
        } else {
            huff = 0;
        }

        // go to next symbol, update count, len
        sym += 1;
        count[len as usize] -= 1;
        if count[len as usize] == 0 {
            if len == max {
                break;
            }
            len = lens[work[sym] as usize] as u32;
        }

        // create new sub-table if needed
        if len > root && (huff & mask) != low {
            // if first time, transition to sub-tables
            if drop == 0 {
                drop = root;
            }

            // increment past last table
            next += min as usize; // here min is 1 << curr

            // determine length of next table
            curr = len - drop;
            left = 1i32 << curr;
            while curr + drop < max {
                left -= count[(curr + drop) as usize] as i32;
                if left <= 0 {
                    break;
                }
                curr += 1;
                left <<= 1;
            }

            // check for enough space
            used += 1u32 << curr;
            if (ty == CodeType::Lens && used > ENOUGH_LENS)
                || (ty == CodeType::Dists && used > ENOUGH_DISTS)
            {
                return 1;
            }

            // point entry in root table to sub-table
            low = huff & mask;
            table[base_off + low as usize] = Code {
                op: curr as u8,
                bits: root as u8,
                val: (next - base_off) as u16,
            };
        }
    }

    // fill in remaining table entry if code is incomplete (guaranteed to have at most one remaining entry,
    // since if the code is incomplete, the maximum code length that was allowed to get this far is one bit)
    if huff != 0 {
        table[next + huff as usize] = Code {
            op: 64,
            bits: (len - drop) as u8,
            val: 0,
        };
    }

    // set return parameters
    *next_off = base_off + used as usize;
    *bits = root;
    0
}

// C: inffixed.h (generated by makefixed(); copied verbatim from the pinned tree)
pub(crate) static LENFIX: [Code; 512] = [
    Code {
        op: 96,
        bits: 7,
        val: 0,
    },
    Code {
        op: 0,
        bits: 8,
        val: 80,
    },
    Code {
        op: 0,
        bits: 8,
        val: 16,
    },
    Code {
        op: 20,
        bits: 8,
        val: 115,
    },
    Code {
        op: 18,
        bits: 7,
        val: 31,
    },
    Code {
        op: 0,
        bits: 8,
        val: 112,
    },
    Code {
        op: 0,
        bits: 8,
        val: 48,
    },
    Code {
        op: 0,
        bits: 9,
        val: 192,
    },
    Code {
        op: 16,
        bits: 7,
        val: 10,
    },
    Code {
        op: 0,
        bits: 8,
        val: 96,
    },
    Code {
        op: 0,
        bits: 8,
        val: 32,
    },
    Code {
        op: 0,
        bits: 9,
        val: 160,
    },
    Code {
        op: 0,
        bits: 8,
        val: 0,
    },
    Code {
        op: 0,
        bits: 8,
        val: 128,
    },
    Code {
        op: 0,
        bits: 8,
        val: 64,
    },
    Code {
        op: 0,
        bits: 9,
        val: 224,
    },
    Code {
        op: 16,
        bits: 7,
        val: 6,
    },
    Code {
        op: 0,
        bits: 8,
        val: 88,
    },
    Code {
        op: 0,
        bits: 8,
        val: 24,
    },
    Code {
        op: 0,
        bits: 9,
        val: 144,
    },
    Code {
        op: 19,
        bits: 7,
        val: 59,
    },
    Code {
        op: 0,
        bits: 8,
        val: 120,
    },
    Code {
        op: 0,
        bits: 8,
        val: 56,
    },
    Code {
        op: 0,
        bits: 9,
        val: 208,
    },
    Code {
        op: 17,
        bits: 7,
        val: 17,
    },
    Code {
        op: 0,
        bits: 8,
        val: 104,
    },
    Code {
        op: 0,
        bits: 8,
        val: 40,
    },
    Code {
        op: 0,
        bits: 9,
        val: 176,
    },
    Code {
        op: 0,
        bits: 8,
        val: 8,
    },
    Code {
        op: 0,
        bits: 8,
        val: 136,
    },
    Code {
        op: 0,
        bits: 8,
        val: 72,
    },
    Code {
        op: 0,
        bits: 9,
        val: 240,
    },
    Code {
        op: 16,
        bits: 7,
        val: 4,
    },
    Code {
        op: 0,
        bits: 8,
        val: 84,
    },
    Code {
        op: 0,
        bits: 8,
        val: 20,
    },
    Code {
        op: 21,
        bits: 8,
        val: 227,
    },
    Code {
        op: 19,
        bits: 7,
        val: 43,
    },
    Code {
        op: 0,
        bits: 8,
        val: 116,
    },
    Code {
        op: 0,
        bits: 8,
        val: 52,
    },
    Code {
        op: 0,
        bits: 9,
        val: 200,
    },
    Code {
        op: 17,
        bits: 7,
        val: 13,
    },
    Code {
        op: 0,
        bits: 8,
        val: 100,
    },
    Code {
        op: 0,
        bits: 8,
        val: 36,
    },
    Code {
        op: 0,
        bits: 9,
        val: 168,
    },
    Code {
        op: 0,
        bits: 8,
        val: 4,
    },
    Code {
        op: 0,
        bits: 8,
        val: 132,
    },
    Code {
        op: 0,
        bits: 8,
        val: 68,
    },
    Code {
        op: 0,
        bits: 9,
        val: 232,
    },
    Code {
        op: 16,
        bits: 7,
        val: 8,
    },
    Code {
        op: 0,
        bits: 8,
        val: 92,
    },
    Code {
        op: 0,
        bits: 8,
        val: 28,
    },
    Code {
        op: 0,
        bits: 9,
        val: 152,
    },
    Code {
        op: 20,
        bits: 7,
        val: 83,
    },
    Code {
        op: 0,
        bits: 8,
        val: 124,
    },
    Code {
        op: 0,
        bits: 8,
        val: 60,
    },
    Code {
        op: 0,
        bits: 9,
        val: 216,
    },
    Code {
        op: 18,
        bits: 7,
        val: 23,
    },
    Code {
        op: 0,
        bits: 8,
        val: 108,
    },
    Code {
        op: 0,
        bits: 8,
        val: 44,
    },
    Code {
        op: 0,
        bits: 9,
        val: 184,
    },
    Code {
        op: 0,
        bits: 8,
        val: 12,
    },
    Code {
        op: 0,
        bits: 8,
        val: 140,
    },
    Code {
        op: 0,
        bits: 8,
        val: 76,
    },
    Code {
        op: 0,
        bits: 9,
        val: 248,
    },
    Code {
        op: 16,
        bits: 7,
        val: 3,
    },
    Code {
        op: 0,
        bits: 8,
        val: 82,
    },
    Code {
        op: 0,
        bits: 8,
        val: 18,
    },
    Code {
        op: 21,
        bits: 8,
        val: 163,
    },
    Code {
        op: 19,
        bits: 7,
        val: 35,
    },
    Code {
        op: 0,
        bits: 8,
        val: 114,
    },
    Code {
        op: 0,
        bits: 8,
        val: 50,
    },
    Code {
        op: 0,
        bits: 9,
        val: 196,
    },
    Code {
        op: 17,
        bits: 7,
        val: 11,
    },
    Code {
        op: 0,
        bits: 8,
        val: 98,
    },
    Code {
        op: 0,
        bits: 8,
        val: 34,
    },
    Code {
        op: 0,
        bits: 9,
        val: 164,
    },
    Code {
        op: 0,
        bits: 8,
        val: 2,
    },
    Code {
        op: 0,
        bits: 8,
        val: 130,
    },
    Code {
        op: 0,
        bits: 8,
        val: 66,
    },
    Code {
        op: 0,
        bits: 9,
        val: 228,
    },
    Code {
        op: 16,
        bits: 7,
        val: 7,
    },
    Code {
        op: 0,
        bits: 8,
        val: 90,
    },
    Code {
        op: 0,
        bits: 8,
        val: 26,
    },
    Code {
        op: 0,
        bits: 9,
        val: 148,
    },
    Code {
        op: 20,
        bits: 7,
        val: 67,
    },
    Code {
        op: 0,
        bits: 8,
        val: 122,
    },
    Code {
        op: 0,
        bits: 8,
        val: 58,
    },
    Code {
        op: 0,
        bits: 9,
        val: 212,
    },
    Code {
        op: 18,
        bits: 7,
        val: 19,
    },
    Code {
        op: 0,
        bits: 8,
        val: 106,
    },
    Code {
        op: 0,
        bits: 8,
        val: 42,
    },
    Code {
        op: 0,
        bits: 9,
        val: 180,
    },
    Code {
        op: 0,
        bits: 8,
        val: 10,
    },
    Code {
        op: 0,
        bits: 8,
        val: 138,
    },
    Code {
        op: 0,
        bits: 8,
        val: 74,
    },
    Code {
        op: 0,
        bits: 9,
        val: 244,
    },
    Code {
        op: 16,
        bits: 7,
        val: 5,
    },
    Code {
        op: 0,
        bits: 8,
        val: 86,
    },
    Code {
        op: 0,
        bits: 8,
        val: 22,
    },
    Code {
        op: 64,
        bits: 8,
        val: 0,
    },
    Code {
        op: 19,
        bits: 7,
        val: 51,
    },
    Code {
        op: 0,
        bits: 8,
        val: 118,
    },
    Code {
        op: 0,
        bits: 8,
        val: 54,
    },
    Code {
        op: 0,
        bits: 9,
        val: 204,
    },
    Code {
        op: 17,
        bits: 7,
        val: 15,
    },
    Code {
        op: 0,
        bits: 8,
        val: 102,
    },
    Code {
        op: 0,
        bits: 8,
        val: 38,
    },
    Code {
        op: 0,
        bits: 9,
        val: 172,
    },
    Code {
        op: 0,
        bits: 8,
        val: 6,
    },
    Code {
        op: 0,
        bits: 8,
        val: 134,
    },
    Code {
        op: 0,
        bits: 8,
        val: 70,
    },
    Code {
        op: 0,
        bits: 9,
        val: 236,
    },
    Code {
        op: 16,
        bits: 7,
        val: 9,
    },
    Code {
        op: 0,
        bits: 8,
        val: 94,
    },
    Code {
        op: 0,
        bits: 8,
        val: 30,
    },
    Code {
        op: 0,
        bits: 9,
        val: 156,
    },
    Code {
        op: 20,
        bits: 7,
        val: 99,
    },
    Code {
        op: 0,
        bits: 8,
        val: 126,
    },
    Code {
        op: 0,
        bits: 8,
        val: 62,
    },
    Code {
        op: 0,
        bits: 9,
        val: 220,
    },
    Code {
        op: 18,
        bits: 7,
        val: 27,
    },
    Code {
        op: 0,
        bits: 8,
        val: 110,
    },
    Code {
        op: 0,
        bits: 8,
        val: 46,
    },
    Code {
        op: 0,
        bits: 9,
        val: 188,
    },
    Code {
        op: 0,
        bits: 8,
        val: 14,
    },
    Code {
        op: 0,
        bits: 8,
        val: 142,
    },
    Code {
        op: 0,
        bits: 8,
        val: 78,
    },
    Code {
        op: 0,
        bits: 9,
        val: 252,
    },
    Code {
        op: 96,
        bits: 7,
        val: 0,
    },
    Code {
        op: 0,
        bits: 8,
        val: 81,
    },
    Code {
        op: 0,
        bits: 8,
        val: 17,
    },
    Code {
        op: 21,
        bits: 8,
        val: 131,
    },
    Code {
        op: 18,
        bits: 7,
        val: 31,
    },
    Code {
        op: 0,
        bits: 8,
        val: 113,
    },
    Code {
        op: 0,
        bits: 8,
        val: 49,
    },
    Code {
        op: 0,
        bits: 9,
        val: 194,
    },
    Code {
        op: 16,
        bits: 7,
        val: 10,
    },
    Code {
        op: 0,
        bits: 8,
        val: 97,
    },
    Code {
        op: 0,
        bits: 8,
        val: 33,
    },
    Code {
        op: 0,
        bits: 9,
        val: 162,
    },
    Code {
        op: 0,
        bits: 8,
        val: 1,
    },
    Code {
        op: 0,
        bits: 8,
        val: 129,
    },
    Code {
        op: 0,
        bits: 8,
        val: 65,
    },
    Code {
        op: 0,
        bits: 9,
        val: 226,
    },
    Code {
        op: 16,
        bits: 7,
        val: 6,
    },
    Code {
        op: 0,
        bits: 8,
        val: 89,
    },
    Code {
        op: 0,
        bits: 8,
        val: 25,
    },
    Code {
        op: 0,
        bits: 9,
        val: 146,
    },
    Code {
        op: 19,
        bits: 7,
        val: 59,
    },
    Code {
        op: 0,
        bits: 8,
        val: 121,
    },
    Code {
        op: 0,
        bits: 8,
        val: 57,
    },
    Code {
        op: 0,
        bits: 9,
        val: 210,
    },
    Code {
        op: 17,
        bits: 7,
        val: 17,
    },
    Code {
        op: 0,
        bits: 8,
        val: 105,
    },
    Code {
        op: 0,
        bits: 8,
        val: 41,
    },
    Code {
        op: 0,
        bits: 9,
        val: 178,
    },
    Code {
        op: 0,
        bits: 8,
        val: 9,
    },
    Code {
        op: 0,
        bits: 8,
        val: 137,
    },
    Code {
        op: 0,
        bits: 8,
        val: 73,
    },
    Code {
        op: 0,
        bits: 9,
        val: 242,
    },
    Code {
        op: 16,
        bits: 7,
        val: 4,
    },
    Code {
        op: 0,
        bits: 8,
        val: 85,
    },
    Code {
        op: 0,
        bits: 8,
        val: 21,
    },
    Code {
        op: 16,
        bits: 8,
        val: 258,
    },
    Code {
        op: 19,
        bits: 7,
        val: 43,
    },
    Code {
        op: 0,
        bits: 8,
        val: 117,
    },
    Code {
        op: 0,
        bits: 8,
        val: 53,
    },
    Code {
        op: 0,
        bits: 9,
        val: 202,
    },
    Code {
        op: 17,
        bits: 7,
        val: 13,
    },
    Code {
        op: 0,
        bits: 8,
        val: 101,
    },
    Code {
        op: 0,
        bits: 8,
        val: 37,
    },
    Code {
        op: 0,
        bits: 9,
        val: 170,
    },
    Code {
        op: 0,
        bits: 8,
        val: 5,
    },
    Code {
        op: 0,
        bits: 8,
        val: 133,
    },
    Code {
        op: 0,
        bits: 8,
        val: 69,
    },
    Code {
        op: 0,
        bits: 9,
        val: 234,
    },
    Code {
        op: 16,
        bits: 7,
        val: 8,
    },
    Code {
        op: 0,
        bits: 8,
        val: 93,
    },
    Code {
        op: 0,
        bits: 8,
        val: 29,
    },
    Code {
        op: 0,
        bits: 9,
        val: 154,
    },
    Code {
        op: 20,
        bits: 7,
        val: 83,
    },
    Code {
        op: 0,
        bits: 8,
        val: 125,
    },
    Code {
        op: 0,
        bits: 8,
        val: 61,
    },
    Code {
        op: 0,
        bits: 9,
        val: 218,
    },
    Code {
        op: 18,
        bits: 7,
        val: 23,
    },
    Code {
        op: 0,
        bits: 8,
        val: 109,
    },
    Code {
        op: 0,
        bits: 8,
        val: 45,
    },
    Code {
        op: 0,
        bits: 9,
        val: 186,
    },
    Code {
        op: 0,
        bits: 8,
        val: 13,
    },
    Code {
        op: 0,
        bits: 8,
        val: 141,
    },
    Code {
        op: 0,
        bits: 8,
        val: 77,
    },
    Code {
        op: 0,
        bits: 9,
        val: 250,
    },
    Code {
        op: 16,
        bits: 7,
        val: 3,
    },
    Code {
        op: 0,
        bits: 8,
        val: 83,
    },
    Code {
        op: 0,
        bits: 8,
        val: 19,
    },
    Code {
        op: 21,
        bits: 8,
        val: 195,
    },
    Code {
        op: 19,
        bits: 7,
        val: 35,
    },
    Code {
        op: 0,
        bits: 8,
        val: 115,
    },
    Code {
        op: 0,
        bits: 8,
        val: 51,
    },
    Code {
        op: 0,
        bits: 9,
        val: 198,
    },
    Code {
        op: 17,
        bits: 7,
        val: 11,
    },
    Code {
        op: 0,
        bits: 8,
        val: 99,
    },
    Code {
        op: 0,
        bits: 8,
        val: 35,
    },
    Code {
        op: 0,
        bits: 9,
        val: 166,
    },
    Code {
        op: 0,
        bits: 8,
        val: 3,
    },
    Code {
        op: 0,
        bits: 8,
        val: 131,
    },
    Code {
        op: 0,
        bits: 8,
        val: 67,
    },
    Code {
        op: 0,
        bits: 9,
        val: 230,
    },
    Code {
        op: 16,
        bits: 7,
        val: 7,
    },
    Code {
        op: 0,
        bits: 8,
        val: 91,
    },
    Code {
        op: 0,
        bits: 8,
        val: 27,
    },
    Code {
        op: 0,
        bits: 9,
        val: 150,
    },
    Code {
        op: 20,
        bits: 7,
        val: 67,
    },
    Code {
        op: 0,
        bits: 8,
        val: 123,
    },
    Code {
        op: 0,
        bits: 8,
        val: 59,
    },
    Code {
        op: 0,
        bits: 9,
        val: 214,
    },
    Code {
        op: 18,
        bits: 7,
        val: 19,
    },
    Code {
        op: 0,
        bits: 8,
        val: 107,
    },
    Code {
        op: 0,
        bits: 8,
        val: 43,
    },
    Code {
        op: 0,
        bits: 9,
        val: 182,
    },
    Code {
        op: 0,
        bits: 8,
        val: 11,
    },
    Code {
        op: 0,
        bits: 8,
        val: 139,
    },
    Code {
        op: 0,
        bits: 8,
        val: 75,
    },
    Code {
        op: 0,
        bits: 9,
        val: 246,
    },
    Code {
        op: 16,
        bits: 7,
        val: 5,
    },
    Code {
        op: 0,
        bits: 8,
        val: 87,
    },
    Code {
        op: 0,
        bits: 8,
        val: 23,
    },
    Code {
        op: 64,
        bits: 8,
        val: 0,
    },
    Code {
        op: 19,
        bits: 7,
        val: 51,
    },
    Code {
        op: 0,
        bits: 8,
        val: 119,
    },
    Code {
        op: 0,
        bits: 8,
        val: 55,
    },
    Code {
        op: 0,
        bits: 9,
        val: 206,
    },
    Code {
        op: 17,
        bits: 7,
        val: 15,
    },
    Code {
        op: 0,
        bits: 8,
        val: 103,
    },
    Code {
        op: 0,
        bits: 8,
        val: 39,
    },
    Code {
        op: 0,
        bits: 9,
        val: 174,
    },
    Code {
        op: 0,
        bits: 8,
        val: 7,
    },
    Code {
        op: 0,
        bits: 8,
        val: 135,
    },
    Code {
        op: 0,
        bits: 8,
        val: 71,
    },
    Code {
        op: 0,
        bits: 9,
        val: 238,
    },
    Code {
        op: 16,
        bits: 7,
        val: 9,
    },
    Code {
        op: 0,
        bits: 8,
        val: 95,
    },
    Code {
        op: 0,
        bits: 8,
        val: 31,
    },
    Code {
        op: 0,
        bits: 9,
        val: 158,
    },
    Code {
        op: 20,
        bits: 7,
        val: 99,
    },
    Code {
        op: 0,
        bits: 8,
        val: 127,
    },
    Code {
        op: 0,
        bits: 8,
        val: 63,
    },
    Code {
        op: 0,
        bits: 9,
        val: 222,
    },
    Code {
        op: 18,
        bits: 7,
        val: 27,
    },
    Code {
        op: 0,
        bits: 8,
        val: 111,
    },
    Code {
        op: 0,
        bits: 8,
        val: 47,
    },
    Code {
        op: 0,
        bits: 9,
        val: 190,
    },
    Code {
        op: 0,
        bits: 8,
        val: 15,
    },
    Code {
        op: 0,
        bits: 8,
        val: 143,
    },
    Code {
        op: 0,
        bits: 8,
        val: 79,
    },
    Code {
        op: 0,
        bits: 9,
        val: 254,
    },
    Code {
        op: 96,
        bits: 7,
        val: 0,
    },
    Code {
        op: 0,
        bits: 8,
        val: 80,
    },
    Code {
        op: 0,
        bits: 8,
        val: 16,
    },
    Code {
        op: 20,
        bits: 8,
        val: 115,
    },
    Code {
        op: 18,
        bits: 7,
        val: 31,
    },
    Code {
        op: 0,
        bits: 8,
        val: 112,
    },
    Code {
        op: 0,
        bits: 8,
        val: 48,
    },
    Code {
        op: 0,
        bits: 9,
        val: 193,
    },
    Code {
        op: 16,
        bits: 7,
        val: 10,
    },
    Code {
        op: 0,
        bits: 8,
        val: 96,
    },
    Code {
        op: 0,
        bits: 8,
        val: 32,
    },
    Code {
        op: 0,
        bits: 9,
        val: 161,
    },
    Code {
        op: 0,
        bits: 8,
        val: 0,
    },
    Code {
        op: 0,
        bits: 8,
        val: 128,
    },
    Code {
        op: 0,
        bits: 8,
        val: 64,
    },
    Code {
        op: 0,
        bits: 9,
        val: 225,
    },
    Code {
        op: 16,
        bits: 7,
        val: 6,
    },
    Code {
        op: 0,
        bits: 8,
        val: 88,
    },
    Code {
        op: 0,
        bits: 8,
        val: 24,
    },
    Code {
        op: 0,
        bits: 9,
        val: 145,
    },
    Code {
        op: 19,
        bits: 7,
        val: 59,
    },
    Code {
        op: 0,
        bits: 8,
        val: 120,
    },
    Code {
        op: 0,
        bits: 8,
        val: 56,
    },
    Code {
        op: 0,
        bits: 9,
        val: 209,
    },
    Code {
        op: 17,
        bits: 7,
        val: 17,
    },
    Code {
        op: 0,
        bits: 8,
        val: 104,
    },
    Code {
        op: 0,
        bits: 8,
        val: 40,
    },
    Code {
        op: 0,
        bits: 9,
        val: 177,
    },
    Code {
        op: 0,
        bits: 8,
        val: 8,
    },
    Code {
        op: 0,
        bits: 8,
        val: 136,
    },
    Code {
        op: 0,
        bits: 8,
        val: 72,
    },
    Code {
        op: 0,
        bits: 9,
        val: 241,
    },
    Code {
        op: 16,
        bits: 7,
        val: 4,
    },
    Code {
        op: 0,
        bits: 8,
        val: 84,
    },
    Code {
        op: 0,
        bits: 8,
        val: 20,
    },
    Code {
        op: 21,
        bits: 8,
        val: 227,
    },
    Code {
        op: 19,
        bits: 7,
        val: 43,
    },
    Code {
        op: 0,
        bits: 8,
        val: 116,
    },
    Code {
        op: 0,
        bits: 8,
        val: 52,
    },
    Code {
        op: 0,
        bits: 9,
        val: 201,
    },
    Code {
        op: 17,
        bits: 7,
        val: 13,
    },
    Code {
        op: 0,
        bits: 8,
        val: 100,
    },
    Code {
        op: 0,
        bits: 8,
        val: 36,
    },
    Code {
        op: 0,
        bits: 9,
        val: 169,
    },
    Code {
        op: 0,
        bits: 8,
        val: 4,
    },
    Code {
        op: 0,
        bits: 8,
        val: 132,
    },
    Code {
        op: 0,
        bits: 8,
        val: 68,
    },
    Code {
        op: 0,
        bits: 9,
        val: 233,
    },
    Code {
        op: 16,
        bits: 7,
        val: 8,
    },
    Code {
        op: 0,
        bits: 8,
        val: 92,
    },
    Code {
        op: 0,
        bits: 8,
        val: 28,
    },
    Code {
        op: 0,
        bits: 9,
        val: 153,
    },
    Code {
        op: 20,
        bits: 7,
        val: 83,
    },
    Code {
        op: 0,
        bits: 8,
        val: 124,
    },
    Code {
        op: 0,
        bits: 8,
        val: 60,
    },
    Code {
        op: 0,
        bits: 9,
        val: 217,
    },
    Code {
        op: 18,
        bits: 7,
        val: 23,
    },
    Code {
        op: 0,
        bits: 8,
        val: 108,
    },
    Code {
        op: 0,
        bits: 8,
        val: 44,
    },
    Code {
        op: 0,
        bits: 9,
        val: 185,
    },
    Code {
        op: 0,
        bits: 8,
        val: 12,
    },
    Code {
        op: 0,
        bits: 8,
        val: 140,
    },
    Code {
        op: 0,
        bits: 8,
        val: 76,
    },
    Code {
        op: 0,
        bits: 9,
        val: 249,
    },
    Code {
        op: 16,
        bits: 7,
        val: 3,
    },
    Code {
        op: 0,
        bits: 8,
        val: 82,
    },
    Code {
        op: 0,
        bits: 8,
        val: 18,
    },
    Code {
        op: 21,
        bits: 8,
        val: 163,
    },
    Code {
        op: 19,
        bits: 7,
        val: 35,
    },
    Code {
        op: 0,
        bits: 8,
        val: 114,
    },
    Code {
        op: 0,
        bits: 8,
        val: 50,
    },
    Code {
        op: 0,
        bits: 9,
        val: 197,
    },
    Code {
        op: 17,
        bits: 7,
        val: 11,
    },
    Code {
        op: 0,
        bits: 8,
        val: 98,
    },
    Code {
        op: 0,
        bits: 8,
        val: 34,
    },
    Code {
        op: 0,
        bits: 9,
        val: 165,
    },
    Code {
        op: 0,
        bits: 8,
        val: 2,
    },
    Code {
        op: 0,
        bits: 8,
        val: 130,
    },
    Code {
        op: 0,
        bits: 8,
        val: 66,
    },
    Code {
        op: 0,
        bits: 9,
        val: 229,
    },
    Code {
        op: 16,
        bits: 7,
        val: 7,
    },
    Code {
        op: 0,
        bits: 8,
        val: 90,
    },
    Code {
        op: 0,
        bits: 8,
        val: 26,
    },
    Code {
        op: 0,
        bits: 9,
        val: 149,
    },
    Code {
        op: 20,
        bits: 7,
        val: 67,
    },
    Code {
        op: 0,
        bits: 8,
        val: 122,
    },
    Code {
        op: 0,
        bits: 8,
        val: 58,
    },
    Code {
        op: 0,
        bits: 9,
        val: 213,
    },
    Code {
        op: 18,
        bits: 7,
        val: 19,
    },
    Code {
        op: 0,
        bits: 8,
        val: 106,
    },
    Code {
        op: 0,
        bits: 8,
        val: 42,
    },
    Code {
        op: 0,
        bits: 9,
        val: 181,
    },
    Code {
        op: 0,
        bits: 8,
        val: 10,
    },
    Code {
        op: 0,
        bits: 8,
        val: 138,
    },
    Code {
        op: 0,
        bits: 8,
        val: 74,
    },
    Code {
        op: 0,
        bits: 9,
        val: 245,
    },
    Code {
        op: 16,
        bits: 7,
        val: 5,
    },
    Code {
        op: 0,
        bits: 8,
        val: 86,
    },
    Code {
        op: 0,
        bits: 8,
        val: 22,
    },
    Code {
        op: 64,
        bits: 8,
        val: 0,
    },
    Code {
        op: 19,
        bits: 7,
        val: 51,
    },
    Code {
        op: 0,
        bits: 8,
        val: 118,
    },
    Code {
        op: 0,
        bits: 8,
        val: 54,
    },
    Code {
        op: 0,
        bits: 9,
        val: 205,
    },
    Code {
        op: 17,
        bits: 7,
        val: 15,
    },
    Code {
        op: 0,
        bits: 8,
        val: 102,
    },
    Code {
        op: 0,
        bits: 8,
        val: 38,
    },
    Code {
        op: 0,
        bits: 9,
        val: 173,
    },
    Code {
        op: 0,
        bits: 8,
        val: 6,
    },
    Code {
        op: 0,
        bits: 8,
        val: 134,
    },
    Code {
        op: 0,
        bits: 8,
        val: 70,
    },
    Code {
        op: 0,
        bits: 9,
        val: 237,
    },
    Code {
        op: 16,
        bits: 7,
        val: 9,
    },
    Code {
        op: 0,
        bits: 8,
        val: 94,
    },
    Code {
        op: 0,
        bits: 8,
        val: 30,
    },
    Code {
        op: 0,
        bits: 9,
        val: 157,
    },
    Code {
        op: 20,
        bits: 7,
        val: 99,
    },
    Code {
        op: 0,
        bits: 8,
        val: 126,
    },
    Code {
        op: 0,
        bits: 8,
        val: 62,
    },
    Code {
        op: 0,
        bits: 9,
        val: 221,
    },
    Code {
        op: 18,
        bits: 7,
        val: 27,
    },
    Code {
        op: 0,
        bits: 8,
        val: 110,
    },
    Code {
        op: 0,
        bits: 8,
        val: 46,
    },
    Code {
        op: 0,
        bits: 9,
        val: 189,
    },
    Code {
        op: 0,
        bits: 8,
        val: 14,
    },
    Code {
        op: 0,
        bits: 8,
        val: 142,
    },
    Code {
        op: 0,
        bits: 8,
        val: 78,
    },
    Code {
        op: 0,
        bits: 9,
        val: 253,
    },
    Code {
        op: 96,
        bits: 7,
        val: 0,
    },
    Code {
        op: 0,
        bits: 8,
        val: 81,
    },
    Code {
        op: 0,
        bits: 8,
        val: 17,
    },
    Code {
        op: 21,
        bits: 8,
        val: 131,
    },
    Code {
        op: 18,
        bits: 7,
        val: 31,
    },
    Code {
        op: 0,
        bits: 8,
        val: 113,
    },
    Code {
        op: 0,
        bits: 8,
        val: 49,
    },
    Code {
        op: 0,
        bits: 9,
        val: 195,
    },
    Code {
        op: 16,
        bits: 7,
        val: 10,
    },
    Code {
        op: 0,
        bits: 8,
        val: 97,
    },
    Code {
        op: 0,
        bits: 8,
        val: 33,
    },
    Code {
        op: 0,
        bits: 9,
        val: 163,
    },
    Code {
        op: 0,
        bits: 8,
        val: 1,
    },
    Code {
        op: 0,
        bits: 8,
        val: 129,
    },
    Code {
        op: 0,
        bits: 8,
        val: 65,
    },
    Code {
        op: 0,
        bits: 9,
        val: 227,
    },
    Code {
        op: 16,
        bits: 7,
        val: 6,
    },
    Code {
        op: 0,
        bits: 8,
        val: 89,
    },
    Code {
        op: 0,
        bits: 8,
        val: 25,
    },
    Code {
        op: 0,
        bits: 9,
        val: 147,
    },
    Code {
        op: 19,
        bits: 7,
        val: 59,
    },
    Code {
        op: 0,
        bits: 8,
        val: 121,
    },
    Code {
        op: 0,
        bits: 8,
        val: 57,
    },
    Code {
        op: 0,
        bits: 9,
        val: 211,
    },
    Code {
        op: 17,
        bits: 7,
        val: 17,
    },
    Code {
        op: 0,
        bits: 8,
        val: 105,
    },
    Code {
        op: 0,
        bits: 8,
        val: 41,
    },
    Code {
        op: 0,
        bits: 9,
        val: 179,
    },
    Code {
        op: 0,
        bits: 8,
        val: 9,
    },
    Code {
        op: 0,
        bits: 8,
        val: 137,
    },
    Code {
        op: 0,
        bits: 8,
        val: 73,
    },
    Code {
        op: 0,
        bits: 9,
        val: 243,
    },
    Code {
        op: 16,
        bits: 7,
        val: 4,
    },
    Code {
        op: 0,
        bits: 8,
        val: 85,
    },
    Code {
        op: 0,
        bits: 8,
        val: 21,
    },
    Code {
        op: 16,
        bits: 8,
        val: 258,
    },
    Code {
        op: 19,
        bits: 7,
        val: 43,
    },
    Code {
        op: 0,
        bits: 8,
        val: 117,
    },
    Code {
        op: 0,
        bits: 8,
        val: 53,
    },
    Code {
        op: 0,
        bits: 9,
        val: 203,
    },
    Code {
        op: 17,
        bits: 7,
        val: 13,
    },
    Code {
        op: 0,
        bits: 8,
        val: 101,
    },
    Code {
        op: 0,
        bits: 8,
        val: 37,
    },
    Code {
        op: 0,
        bits: 9,
        val: 171,
    },
    Code {
        op: 0,
        bits: 8,
        val: 5,
    },
    Code {
        op: 0,
        bits: 8,
        val: 133,
    },
    Code {
        op: 0,
        bits: 8,
        val: 69,
    },
    Code {
        op: 0,
        bits: 9,
        val: 235,
    },
    Code {
        op: 16,
        bits: 7,
        val: 8,
    },
    Code {
        op: 0,
        bits: 8,
        val: 93,
    },
    Code {
        op: 0,
        bits: 8,
        val: 29,
    },
    Code {
        op: 0,
        bits: 9,
        val: 155,
    },
    Code {
        op: 20,
        bits: 7,
        val: 83,
    },
    Code {
        op: 0,
        bits: 8,
        val: 125,
    },
    Code {
        op: 0,
        bits: 8,
        val: 61,
    },
    Code {
        op: 0,
        bits: 9,
        val: 219,
    },
    Code {
        op: 18,
        bits: 7,
        val: 23,
    },
    Code {
        op: 0,
        bits: 8,
        val: 109,
    },
    Code {
        op: 0,
        bits: 8,
        val: 45,
    },
    Code {
        op: 0,
        bits: 9,
        val: 187,
    },
    Code {
        op: 0,
        bits: 8,
        val: 13,
    },
    Code {
        op: 0,
        bits: 8,
        val: 141,
    },
    Code {
        op: 0,
        bits: 8,
        val: 77,
    },
    Code {
        op: 0,
        bits: 9,
        val: 251,
    },
    Code {
        op: 16,
        bits: 7,
        val: 3,
    },
    Code {
        op: 0,
        bits: 8,
        val: 83,
    },
    Code {
        op: 0,
        bits: 8,
        val: 19,
    },
    Code {
        op: 21,
        bits: 8,
        val: 195,
    },
    Code {
        op: 19,
        bits: 7,
        val: 35,
    },
    Code {
        op: 0,
        bits: 8,
        val: 115,
    },
    Code {
        op: 0,
        bits: 8,
        val: 51,
    },
    Code {
        op: 0,
        bits: 9,
        val: 199,
    },
    Code {
        op: 17,
        bits: 7,
        val: 11,
    },
    Code {
        op: 0,
        bits: 8,
        val: 99,
    },
    Code {
        op: 0,
        bits: 8,
        val: 35,
    },
    Code {
        op: 0,
        bits: 9,
        val: 167,
    },
    Code {
        op: 0,
        bits: 8,
        val: 3,
    },
    Code {
        op: 0,
        bits: 8,
        val: 131,
    },
    Code {
        op: 0,
        bits: 8,
        val: 67,
    },
    Code {
        op: 0,
        bits: 9,
        val: 231,
    },
    Code {
        op: 16,
        bits: 7,
        val: 7,
    },
    Code {
        op: 0,
        bits: 8,
        val: 91,
    },
    Code {
        op: 0,
        bits: 8,
        val: 27,
    },
    Code {
        op: 0,
        bits: 9,
        val: 151,
    },
    Code {
        op: 20,
        bits: 7,
        val: 67,
    },
    Code {
        op: 0,
        bits: 8,
        val: 123,
    },
    Code {
        op: 0,
        bits: 8,
        val: 59,
    },
    Code {
        op: 0,
        bits: 9,
        val: 215,
    },
    Code {
        op: 18,
        bits: 7,
        val: 19,
    },
    Code {
        op: 0,
        bits: 8,
        val: 107,
    },
    Code {
        op: 0,
        bits: 8,
        val: 43,
    },
    Code {
        op: 0,
        bits: 9,
        val: 183,
    },
    Code {
        op: 0,
        bits: 8,
        val: 11,
    },
    Code {
        op: 0,
        bits: 8,
        val: 139,
    },
    Code {
        op: 0,
        bits: 8,
        val: 75,
    },
    Code {
        op: 0,
        bits: 9,
        val: 247,
    },
    Code {
        op: 16,
        bits: 7,
        val: 5,
    },
    Code {
        op: 0,
        bits: 8,
        val: 87,
    },
    Code {
        op: 0,
        bits: 8,
        val: 23,
    },
    Code {
        op: 64,
        bits: 8,
        val: 0,
    },
    Code {
        op: 19,
        bits: 7,
        val: 51,
    },
    Code {
        op: 0,
        bits: 8,
        val: 119,
    },
    Code {
        op: 0,
        bits: 8,
        val: 55,
    },
    Code {
        op: 0,
        bits: 9,
        val: 207,
    },
    Code {
        op: 17,
        bits: 7,
        val: 15,
    },
    Code {
        op: 0,
        bits: 8,
        val: 103,
    },
    Code {
        op: 0,
        bits: 8,
        val: 39,
    },
    Code {
        op: 0,
        bits: 9,
        val: 175,
    },
    Code {
        op: 0,
        bits: 8,
        val: 7,
    },
    Code {
        op: 0,
        bits: 8,
        val: 135,
    },
    Code {
        op: 0,
        bits: 8,
        val: 71,
    },
    Code {
        op: 0,
        bits: 9,
        val: 239,
    },
    Code {
        op: 16,
        bits: 7,
        val: 9,
    },
    Code {
        op: 0,
        bits: 8,
        val: 95,
    },
    Code {
        op: 0,
        bits: 8,
        val: 31,
    },
    Code {
        op: 0,
        bits: 9,
        val: 159,
    },
    Code {
        op: 20,
        bits: 7,
        val: 99,
    },
    Code {
        op: 0,
        bits: 8,
        val: 127,
    },
    Code {
        op: 0,
        bits: 8,
        val: 63,
    },
    Code {
        op: 0,
        bits: 9,
        val: 223,
    },
    Code {
        op: 18,
        bits: 7,
        val: 27,
    },
    Code {
        op: 0,
        bits: 8,
        val: 111,
    },
    Code {
        op: 0,
        bits: 8,
        val: 47,
    },
    Code {
        op: 0,
        bits: 9,
        val: 191,
    },
    Code {
        op: 0,
        bits: 8,
        val: 15,
    },
    Code {
        op: 0,
        bits: 8,
        val: 143,
    },
    Code {
        op: 0,
        bits: 8,
        val: 79,
    },
    Code {
        op: 0,
        bits: 9,
        val: 255,
    },
];

pub(crate) static DISTFIX: [Code; 32] = [
    Code {
        op: 16,
        bits: 5,
        val: 1,
    },
    Code {
        op: 23,
        bits: 5,
        val: 257,
    },
    Code {
        op: 19,
        bits: 5,
        val: 17,
    },
    Code {
        op: 27,
        bits: 5,
        val: 4097,
    },
    Code {
        op: 17,
        bits: 5,
        val: 5,
    },
    Code {
        op: 25,
        bits: 5,
        val: 1025,
    },
    Code {
        op: 21,
        bits: 5,
        val: 65,
    },
    Code {
        op: 29,
        bits: 5,
        val: 16385,
    },
    Code {
        op: 16,
        bits: 5,
        val: 3,
    },
    Code {
        op: 24,
        bits: 5,
        val: 513,
    },
    Code {
        op: 20,
        bits: 5,
        val: 33,
    },
    Code {
        op: 28,
        bits: 5,
        val: 8193,
    },
    Code {
        op: 18,
        bits: 5,
        val: 9,
    },
    Code {
        op: 26,
        bits: 5,
        val: 2049,
    },
    Code {
        op: 22,
        bits: 5,
        val: 129,
    },
    Code {
        op: 64,
        bits: 5,
        val: 0,
    },
    Code {
        op: 16,
        bits: 5,
        val: 2,
    },
    Code {
        op: 23,
        bits: 5,
        val: 385,
    },
    Code {
        op: 19,
        bits: 5,
        val: 25,
    },
    Code {
        op: 27,
        bits: 5,
        val: 6145,
    },
    Code {
        op: 17,
        bits: 5,
        val: 7,
    },
    Code {
        op: 25,
        bits: 5,
        val: 1537,
    },
    Code {
        op: 21,
        bits: 5,
        val: 97,
    },
    Code {
        op: 29,
        bits: 5,
        val: 24577,
    },
    Code {
        op: 16,
        bits: 5,
        val: 4,
    },
    Code {
        op: 24,
        bits: 5,
        val: 769,
    },
    Code {
        op: 20,
        bits: 5,
        val: 49,
    },
    Code {
        op: 28,
        bits: 5,
        val: 12289,
    },
    Code {
        op: 18,
        bits: 5,
        val: 13,
    },
    Code {
        op: 26,
        bits: 5,
        val: 3073,
    },
    Code {
        op: 22,
        bits: 5,
        val: 193,
    },
    Code {
        op: 64,
        bits: 5,
        val: 0,
    },
];
