//! Block sorting (C: bzip2-1.0.8/blocksort.c): fallback O(N log^2 N) sort and
//! the main (Sedgewick/Bentley multikey quicksort) sort.
//!
//! The C code aliases `block`, `quadrant` and the fallback `eclass` array onto
//! one allocation; here they are separate buffers.  The observable result
//! (the sorted pointer array, and the block bytes) is identical.

use crate::{BZ_N_OVERSHOOT, BZ_N_QSORT, BZ_N_RADIX};

// ---------------------------------------------------------------------
// Fallback O(N log(N)^2) sorting algorithm, for repetitive blocks
// ---------------------------------------------------------------------

/// C: blocksort.c:34 `fallbackSimpleSort`.
fn fallback_simple_sort(fmap: &mut [u32], eclass: &[u32], lo: i32, hi: i32) {
    if lo == hi {
        return;
    }

    if hi - lo > 3 {
        let mut i = hi - 4;
        while i >= lo {
            let tmp = fmap[i as usize];
            let ec_tmp = eclass[tmp as usize];
            let mut j = i + 4;
            while j <= hi && ec_tmp > eclass[fmap[j as usize] as usize] {
                fmap[(j - 4) as usize] = fmap[j as usize];
                j += 4;
            }
            fmap[(j - 4) as usize] = tmp;
            i -= 1;
        }
    }

    let mut i = hi - 1;
    while i >= lo {
        let tmp = fmap[i as usize];
        let ec_tmp = eclass[tmp as usize];
        let mut j = i + 1;
        while j <= hi && ec_tmp > eclass[fmap[j as usize] as usize] {
            fmap[(j - 1) as usize] = fmap[j as usize];
            j += 1;
        }
        fmap[(j - 1) as usize] = tmp;
        i -= 1;
    }
}

const FALLBACK_QSORT_SMALL_THRESH: i32 = 10;
const FALLBACK_QSORT_STACK_SIZE: usize = 100;

/// C: blocksort.c:81 `fallbackQSort3`.
fn fallback_qsort3(fmap: &mut [u32], eclass: &[u32], lo_st: i32, hi_st: i32) {
    let mut stack_lo = [0i32; FALLBACK_QSORT_STACK_SIZE];
    let mut stack_hi = [0i32; FALLBACK_QSORT_STACK_SIZE];
    let mut r: u32 = 0;
    let mut sp = 0usize;

    stack_lo[sp] = lo_st;
    stack_hi[sp] = hi_st;
    sp += 1;

    while sp > 0 {
        sp -= 1;
        let lo = stack_lo[sp];
        let hi = stack_hi[sp];

        if hi - lo < FALLBACK_QSORT_SMALL_THRESH {
            fallback_simple_sort(fmap, eclass, lo, hi);
            continue;
        }

        r = (r.wrapping_mul(7621).wrapping_add(1)) % 32768;
        let r3 = r % 3;
        let med: u32 = if r3 == 0 {
            eclass[fmap[lo as usize] as usize]
        } else if r3 == 1 {
            eclass[fmap[((lo + hi) >> 1) as usize] as usize]
        } else {
            eclass[fmap[hi as usize] as usize]
        };

        let mut un_lo = lo;
        let mut lt_lo = lo;
        let mut un_hi = hi;
        let mut gt_hi = hi;

        loop {
            loop {
                if un_lo > un_hi {
                    break;
                }
                let n = (eclass[fmap[un_lo as usize] as usize] as i32).wrapping_sub(med as i32);
                if n == 0 {
                    fmap.swap(un_lo as usize, lt_lo as usize);
                    lt_lo += 1;
                    un_lo += 1;
                    continue;
                }
                if n > 0 {
                    break;
                }
                un_lo += 1;
            }
            loop {
                if un_lo > un_hi {
                    break;
                }
                let n = (eclass[fmap[un_hi as usize] as usize] as i32).wrapping_sub(med as i32);
                if n == 0 {
                    fmap.swap(un_hi as usize, gt_hi as usize);
                    gt_hi -= 1;
                    un_hi -= 1;
                    continue;
                }
                if n < 0 {
                    break;
                }
                un_hi -= 1;
            }
            if un_lo > un_hi {
                break;
            }
            fmap.swap(un_lo as usize, un_hi as usize);
            un_lo += 1;
            un_hi -= 1;
        }

        if gt_hi < lt_lo {
            continue;
        }

        let n = (lt_lo - lo).min(un_lo - lt_lo);
        fvswap(fmap, lo, un_lo - n, n);
        let m = (hi - gt_hi).min(gt_hi - un_hi);
        fvswap(fmap, un_lo, hi - m + 1, m);

        let n = lo + un_lo - lt_lo - 1;
        let m = hi - (gt_hi - un_hi) + 1;

        if n - lo > hi - m {
            stack_lo[sp] = lo;
            stack_hi[sp] = n;
            sp += 1;
            stack_lo[sp] = m;
            stack_hi[sp] = hi;
            sp += 1;
        } else {
            stack_lo[sp] = m;
            stack_hi[sp] = hi;
            sp += 1;
            stack_lo[sp] = lo;
            stack_hi[sp] = n;
            sp += 1;
        }
    }
}

#[inline]
fn fvswap(fmap: &mut [u32], p1: i32, p2: i32, n: i32) {
    let mut yyp1 = p1;
    let mut yyp2 = p2;
    let mut yyn = n;
    while yyn > 0 {
        fmap.swap(yyp1 as usize, yyp2 as usize);
        yyp1 += 1;
        yyp2 += 1;
        yyn -= 1;
    }
}

#[inline]
fn set_bh(bhtab: &mut [u32], zz: i32) {
    bhtab[(zz >> 5) as usize] |= 1u32 << (zz & 31);
}

#[inline]
fn clear_bh(bhtab: &mut [u32], zz: i32) {
    bhtab[(zz >> 5) as usize] &= !(1u32 << (zz & 31));
}

#[inline]
fn isset_bh(bhtab: &[u32], zz: i32) -> bool {
    bhtab[(zz >> 5) as usize] & (1u32 << (zz & 31)) != 0
}

#[inline]
fn word_bh(bhtab: &[u32], zz: i32) -> u32 {
    bhtab[(zz >> 5) as usize]
}

#[inline]
fn unaligned_bh(zz: i32) -> bool {
    zz & 0x01f != 0
}

/// C: blocksort.c:181 `fallbackSort`.  `block` holds the input bytes
/// (the C keeps them in the low bytes of `eclass`; they are restored on exit).
fn fallback_sort(
    fmap: &mut [u32],
    eclass: &mut [u32],
    block: &mut [u8],
    bhtab: &mut [u32],
    nblock: i32,
) {
    let mut ftab = [0i32; 257];
    let mut ftab_copy = [0i32; 256];

    for i in 0..nblock as usize {
        ftab[usize::from(block[i])] += 1;
    }
    ftab_copy.copy_from_slice(&ftab[..256]);
    for i in 1..257 {
        ftab[i] += ftab[i - 1];
    }

    for i in 0..nblock {
        let j = usize::from(block[i as usize]);
        let k = ftab[j] - 1;
        ftab[j] = k;
        fmap[k as usize] = i as u32;
    }

    let n_bhtab = 2 + (nblock / 32);
    // DEVIATION: also zero the two words past `n_bhtab` that the C leaves
    // uninitialised (they only receive sentinel bits that are overwritten).
    for w in bhtab.iter_mut().take(n_bhtab as usize + 2) {
        *w = 0;
    }
    for i in 0..256 {
        set_bh(bhtab, ftab[i]);
    }

    for i in 0..32 {
        set_bh(bhtab, nblock + 2 * i);
        clear_bh(bhtab, nblock + 2 * i + 1);
    }

    let mut h: i32 = 1;
    loop {
        let mut j = 0i32;
        for i in 0..nblock {
            if isset_bh(bhtab, i) {
                j = i;
            }
            let mut k = fmap[i as usize] as i32 - h;
            if k < 0 {
                k += nblock;
            }
            eclass[k as usize] = j as u32;
        }

        let mut n_not_done = 0i32;
        let mut r: i32 = -1;
        loop {
            let mut k = r + 1;
            while isset_bh(bhtab, k) && unaligned_bh(k) {
                k += 1;
            }
            if isset_bh(bhtab, k) {
                while word_bh(bhtab, k) == 0xffff_ffff {
                    k += 32;
                }
                while isset_bh(bhtab, k) {
                    k += 1;
                }
            }
            let l = k - 1;
            if l >= nblock {
                break;
            }
            while !isset_bh(bhtab, k) && unaligned_bh(k) {
                k += 1;
            }
            if !isset_bh(bhtab, k) {
                while word_bh(bhtab, k) == 0x0000_0000 {
                    k += 32;
                }
                while !isset_bh(bhtab, k) {
                    k += 1;
                }
            }
            r = k - 1;
            if r >= nblock {
                break;
            }

            if r > l {
                n_not_done += r - l + 1;
                fallback_qsort3(fmap, eclass, l, r);

                let mut cc: i64 = -1;
                for i in l..=r {
                    let cc1 = i64::from(eclass[fmap[i as usize] as usize]);
                    if cc != cc1 {
                        set_bh(bhtab, i);
                        cc = cc1;
                    }
                }
            }
        }

        h = h.wrapping_mul(2);
        if h > nblock || n_not_done == 0 {
            break;
        }
    }

    // Reconstruct the original block.
    let mut j = 0usize;
    for i in 0..nblock as usize {
        while ftab_copy[j] == 0 {
            j += 1;
        }
        ftab_copy[j] -= 1;
        block[fmap[i] as usize] = j as u8;
    }
}

// ---------------------------------------------------------------------
// The main, O(N^2 log(N)) sorting algorithm.
// ---------------------------------------------------------------------

/// C: blocksort.c:353 `mainGtU`.
#[inline]
fn main_gtu(
    mut i1: u32,
    mut i2: u32,
    block: &[u8],
    quadrant: &[u16],
    nblock: u32,
    budget: &mut i32,
) -> bool {
    for _ in 0..12 {
        let c1 = block[i1 as usize];
        let c2 = block[i2 as usize];
        if c1 != c2 {
            return c1 > c2;
        }
        i1 += 1;
        i2 += 1;
    }

    let mut k: i32 = (nblock as i32).wrapping_add(8);

    loop {
        for _ in 0..8 {
            let c1 = block[i1 as usize];
            let c2 = block[i2 as usize];
            if c1 != c2 {
                return c1 > c2;
            }
            let s1 = quadrant[i1 as usize];
            let s2 = quadrant[i2 as usize];
            if s1 != s2 {
                return s1 > s2;
            }
            i1 += 1;
            i2 += 1;
        }

        if i1 >= nblock {
            i1 -= nblock;
        }
        if i2 >= nblock {
            i2 -= nblock;
        }

        k -= 8;
        *budget -= 1;

        if k < 0 {
            break;
        }
    }

    false
}

static INCS: [i32; 14] = [
    1, 4, 13, 40, 121, 364, 1093, 3280, 9841, 29524, 88573, 265720, 797161, 2391484,
];

/// C: blocksort.c:472 `mainSimpleSort`.
#[allow(clippy::too_many_arguments)]
fn main_simple_sort(
    ptr: &mut [u32],
    block: &[u8],
    quadrant: &[u16],
    nblock: i32,
    lo: i32,
    hi: i32,
    d: i32,
    budget: &mut i32,
) {
    let big_n = hi - lo + 1;
    if big_n < 2 {
        return;
    }

    let mut hp = 0usize;
    while INCS[hp] < big_n {
        hp += 1;
    }
    let mut hp = hp as i32 - 1;

    while hp >= 0 {
        let h = INCS[hp as usize];

        let mut i = lo + h;
        'level: loop {
            // The C unrolls this body three times; the budget is only
            // checked after each group of three insertions.
            for _ in 0..3 {
                if i > hi {
                    break 'level;
                }
                let v = ptr[i as usize];
                let mut j = i;
                while main_gtu(
                    ptr[(j - h) as usize].wrapping_add(d as u32),
                    v.wrapping_add(d as u32),
                    block,
                    quadrant,
                    nblock as u32,
                    budget,
                ) {
                    ptr[j as usize] = ptr[(j - h) as usize];
                    j -= h;
                    if j <= (lo + h - 1) {
                        break;
                    }
                }
                ptr[j as usize] = v;
                i += 1;
            }
            if *budget < 0 {
                return;
            }
        }
        hp -= 1;
    }
}

#[inline]
fn mvswap(ptr: &mut [u32], p1: i32, p2: i32, n: i32) {
    let mut yyp1 = p1;
    let mut yyp2 = p2;
    let mut yyn = n;
    while yyn > 0 {
        ptr.swap(yyp1 as usize, yyp2 as usize);
        yyp1 += 1;
        yyp2 += 1;
        yyn -= 1;
    }
}

#[inline]
fn mmed3(mut a: u8, mut b: u8, c: u8) -> u8 {
    if a > b {
        std::mem::swap(&mut a, &mut b);
    }
    if b > c {
        b = c;
        if a > b {
            b = a;
        }
    }
    b
}

const MAIN_QSORT_SMALL_THRESH: i32 = 20;
const MAIN_QSORT_DEPTH_THRESH: i32 = BZ_N_RADIX + BZ_N_QSORT;
const MAIN_QSORT_STACK_SIZE: usize = 100;

/// C: blocksort.c:553 `mainQSort3`.
#[allow(clippy::too_many_arguments)]
fn main_qsort3(
    ptr: &mut [u32],
    block: &[u8],
    quadrant: &[u16],
    nblock: i32,
    lo_st: i32,
    hi_st: i32,
    d_st: i32,
    budget: &mut i32,
) {
    let mut stack_lo = [0i32; MAIN_QSORT_STACK_SIZE];
    let mut stack_hi = [0i32; MAIN_QSORT_STACK_SIZE];
    let mut stack_d = [0i32; MAIN_QSORT_STACK_SIZE];
    let mut next_lo = [0i32; 3];
    let mut next_hi = [0i32; 3];
    let mut next_d = [0i32; 3];

    let mut sp = 0usize;
    stack_lo[sp] = lo_st;
    stack_hi[sp] = hi_st;
    stack_d[sp] = d_st;
    sp += 1;

    while sp > 0 {
        sp -= 1;
        let lo = stack_lo[sp];
        let hi = stack_hi[sp];
        let d = stack_d[sp];

        if hi - lo < MAIN_QSORT_SMALL_THRESH || d > MAIN_QSORT_DEPTH_THRESH {
            main_simple_sort(ptr, block, quadrant, nblock, lo, hi, d, budget);
            if *budget < 0 {
                return;
            }
            continue;
        }

        let du = d as usize;
        let med = i32::from(mmed3(
            block[ptr[lo as usize] as usize + du],
            block[ptr[hi as usize] as usize + du],
            block[ptr[((lo + hi) >> 1) as usize] as usize + du],
        ));

        let mut un_lo = lo;
        let mut lt_lo = lo;
        let mut un_hi = hi;
        let mut gt_hi = hi;

        loop {
            loop {
                if un_lo > un_hi {
                    break;
                }
                let n = i32::from(block[ptr[un_lo as usize] as usize + du]) - med;
                if n == 0 {
                    ptr.swap(un_lo as usize, lt_lo as usize);
                    lt_lo += 1;
                    un_lo += 1;
                    continue;
                }
                if n > 0 {
                    break;
                }
                un_lo += 1;
            }
            loop {
                if un_lo > un_hi {
                    break;
                }
                let n = i32::from(block[ptr[un_hi as usize] as usize + du]) - med;
                if n == 0 {
                    ptr.swap(un_hi as usize, gt_hi as usize);
                    gt_hi -= 1;
                    un_hi -= 1;
                    continue;
                }
                if n < 0 {
                    break;
                }
                un_hi -= 1;
            }
            if un_lo > un_hi {
                break;
            }
            ptr.swap(un_lo as usize, un_hi as usize);
            un_lo += 1;
            un_hi -= 1;
        }

        if gt_hi < lt_lo {
            stack_lo[sp] = lo;
            stack_hi[sp] = hi;
            stack_d[sp] = d + 1;
            sp += 1;
            continue;
        }

        let n = (lt_lo - lo).min(un_lo - lt_lo);
        mvswap(ptr, lo, un_lo - n, n);
        let m = (hi - gt_hi).min(gt_hi - un_hi);
        mvswap(ptr, un_lo, hi - m + 1, m);

        let n = lo + un_lo - lt_lo - 1;
        let m = hi - (gt_hi - un_hi) + 1;

        next_lo[0] = lo;
        next_hi[0] = n;
        next_d[0] = d;
        next_lo[1] = m;
        next_hi[1] = hi;
        next_d[1] = d;
        next_lo[2] = n + 1;
        next_hi[2] = m - 1;
        next_d[2] = d + 1;

        if next_hi[0] - next_lo[0] < next_hi[1] - next_lo[1] {
            swap3(&mut next_lo, &mut next_hi, &mut next_d, 0, 1);
        }
        if next_hi[1] - next_lo[1] < next_hi[2] - next_lo[2] {
            swap3(&mut next_lo, &mut next_hi, &mut next_d, 1, 2);
        }
        if next_hi[0] - next_lo[0] < next_hi[1] - next_lo[1] {
            swap3(&mut next_lo, &mut next_hi, &mut next_d, 0, 1);
        }

        for q in 0..3 {
            stack_lo[sp] = next_lo[q];
            stack_hi[sp] = next_hi[q];
            stack_d[sp] = next_d[q];
            sp += 1;
        }
    }
}

#[inline]
fn swap3(lo: &mut [i32; 3], hi: &mut [i32; 3], d: &mut [i32; 3], a: usize, b: usize) {
    lo.swap(a, b);
    hi.swap(a, b);
    d.swap(a, b);
}

const SETMASK: u32 = 1 << 21;
const CLEARMASK: u32 = !SETMASK;

/// C: blocksort.c:657 `mainSort`.  Returns with `*budget < 0` if abandoned.
/// `block` must have `nblock + BZ_N_OVERSHOOT` bytes, `quadrant` likewise.
fn main_sort(
    ptr: &mut [u32],
    block: &mut [u8],
    quadrant: &mut [u16],
    ftab: &mut [u32],
    nblock: i32,
    budget: &mut i32,
) {
    let mut running_order = [0i32; 256];
    let mut big_done = [false; 256];
    let mut copy_start = [0i32; 256];
    let mut copy_end = [0i32; 256];

    for f in ftab.iter_mut().take(65537) {
        *f = 0;
    }

    let mut j: i32 = i32::from(block[0]) << 8;
    let mut i: i32 = nblock - 1;
    while i >= 3 {
        for q in 0..4 {
            let ii = (i - q) as usize;
            quadrant[ii] = 0;
            j = (j >> 8) | (i32::from(block[ii]) << 8);
            ftab[j as usize] += 1;
        }
        i -= 4;
    }
    while i >= 0 {
        quadrant[i as usize] = 0;
        j = (j >> 8) | (i32::from(block[i as usize]) << 8);
        ftab[j as usize] += 1;
        i -= 1;
    }

    for i in 0..BZ_N_OVERSHOOT as usize {
        block[nblock as usize + i] = block[i];
        quadrant[nblock as usize + i] = 0;
    }

    for i in 1..=65536usize {
        ftab[i] = ftab[i].wrapping_add(ftab[i - 1]);
    }

    let mut s: u16 = (u16::from(block[0])) << 8;
    let mut i: i32 = nblock - 1;
    while i >= 3 {
        for q in 0..4 {
            let ii = (i - q) as usize;
            s = (s >> 8) | (u16::from(block[ii]) << 8);
            let jj = ftab[usize::from(s)].wrapping_sub(1);
            ftab[usize::from(s)] = jj;
            ptr[jj as usize] = ii as u32;
        }
        i -= 4;
    }
    while i >= 0 {
        s = (s >> 8) | (u16::from(block[i as usize]) << 8);
        let jj = ftab[usize::from(s)].wrapping_sub(1);
        ftab[usize::from(s)] = jj;
        ptr[jj as usize] = i as u32;
        i -= 1;
    }

    for i in 0..256usize {
        big_done[i] = false;
        running_order[i] = i as i32;
    }

    {
        let bigfreq = |ftab: &[u32], b: i32| -> u32 {
            ftab[((b + 1) << 8) as usize].wrapping_sub(ftab[(b << 8) as usize])
        };
        let mut h: i32 = 1;
        loop {
            h = 3 * h + 1;
            if h > 256 {
                break;
            }
        }
        loop {
            h /= 3;
            let mut i = h;
            while i <= 255 {
                let vv = running_order[i as usize];
                let mut j = i;
                while bigfreq(ftab, running_order[(j - h) as usize]) > bigfreq(ftab, vv) {
                    running_order[j as usize] = running_order[(j - h) as usize];
                    j -= h;
                    if j <= h - 1 {
                        break;
                    }
                }
                running_order[j as usize] = vv;
                i += 1;
            }
            if h == 1 {
                break;
            }
        }
    }

    for i in 0..=255i32 {
        let ss = running_order[i as usize];

        // Step 1
        for j in 0..=255i32 {
            if j != ss {
                let sb = ((ss << 8) + j) as usize;
                if ftab[sb] & SETMASK == 0 {
                    let lo = (ftab[sb] & CLEARMASK) as i32;
                    let hi = (ftab[sb + 1] & CLEARMASK) as i32 - 1;
                    if hi > lo {
                        main_qsort3(ptr, block, quadrant, nblock, lo, hi, BZ_N_RADIX, budget);
                        if *budget < 0 {
                            return;
                        }
                    }
                }
                ftab[sb] |= SETMASK;
            }
        }

        // Step 2
        for j in 0..=255usize {
            copy_start[j] = (ftab[(j << 8) + ss as usize] & CLEARMASK) as i32;
            copy_end[j] = (ftab[(j << 8) + ss as usize + 1] & CLEARMASK) as i32 - 1;
        }
        let mut j = (ftab[(ss as usize) << 8] & CLEARMASK) as i32;
        while j < copy_start[ss as usize] {
            let mut k = ptr[j as usize] as i32 - 1;
            if k < 0 {
                k += nblock;
            }
            let c1 = usize::from(block[k as usize]);
            if !big_done[c1] {
                ptr[copy_start[c1] as usize] = k as u32;
                copy_start[c1] += 1;
            }
            j += 1;
        }
        let mut j = (ftab[(ss as usize + 1) << 8] & CLEARMASK) as i32 - 1;
        while j > copy_end[ss as usize] {
            let mut k = ptr[j as usize] as i32 - 1;
            if k < 0 {
                k += nblock;
            }
            let c1 = usize::from(block[k as usize]);
            if !big_done[c1] {
                ptr[copy_end[c1] as usize] = k as u32;
                copy_end[c1] -= 1;
            }
            j -= 1;
        }

        for j in 0..=255usize {
            ftab[(j << 8) + ss as usize] |= SETMASK;
        }

        // Step 3
        big_done[ss as usize] = true;

        if i < 255 {
            let bb_start = (ftab[(ss as usize) << 8] & CLEARMASK) as i32;
            let bb_size = (ftab[(ss as usize + 1) << 8] & CLEARMASK) as i32 - bb_start;
            let mut shifts = 0;
            while (bb_size >> shifts) > 65534 {
                shifts += 1;
            }

            let mut j = bb_size - 1;
            while j >= 0 {
                let a2update = ptr[(bb_start + j) as usize] as usize;
                let q_val = (j >> shifts) as u16;
                quadrant[a2update] = q_val;
                if a2update < BZ_N_OVERSHOOT as usize {
                    quadrant[a2update + nblock as usize] = q_val;
                }
                j -= 1;
            }
        }
    }
}

/// Scratch memory for block sorting, owned by the compressor.
pub struct SortScratch {
    pub quadrant: Vec<u16>,
    pub eclass: Vec<u32>,
}

/// C: blocksort.c:1036 `BZ2_blockSort`.  Returns `origPtr`.
///
/// `ptr` is `arr1`, `block` is the first `nblock` bytes of `arr2` (it must
/// have `BZ_N_OVERSHOOT` more bytes allocated), `ftab` has 65537 entries.
pub fn block_sort(
    ptr: &mut [u32],
    block: &mut [u8],
    ftab: &mut [u32],
    scratch: &mut SortScratch,
    nblock: i32,
    work_factor: i32,
) -> i32 {
    if nblock < 10000 {
        ensure_eclass(scratch, nblock);
        fallback_sort(ptr, &mut scratch.eclass, block, ftab, nblock);
    } else {
        let need = nblock as usize + BZ_N_OVERSHOOT as usize;
        if scratch.quadrant.len() < need {
            scratch.quadrant.resize(need, 0);
        }

        let mut wfact = work_factor;
        if wfact < 1 {
            wfact = 1;
        }
        if wfact > 100 {
            wfact = 100;
        }
        let budget_init = nblock * ((wfact - 1) / 3);
        let mut budget = budget_init;

        main_sort(ptr, block, &mut scratch.quadrant, ftab, nblock, &mut budget);

        if budget < 0 {
            ensure_eclass(scratch, nblock);
            fallback_sort(ptr, &mut scratch.eclass, block, ftab, nblock);
        }
    }

    let mut orig_ptr = -1;
    for (i, &p) in ptr.iter().enumerate().take(nblock as usize) {
        if p == 0 {
            orig_ptr = i as i32;
            break;
        }
    }
    orig_ptr
}

fn ensure_eclass(scratch: &mut SortScratch, nblock: i32) {
    if scratch.eclass.len() < nblock as usize {
        scratch.eclass.resize(nblock as usize, 0);
    }
}
