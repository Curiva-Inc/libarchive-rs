//! Histogram functions. C: lib/compress/hist.c
use super::{Res, ZErr};

/// C: HIST_count_simple (libzstd hist.c:26). `count` must hold at least `*max_symbol + 1` entries.
pub fn count_simple(count: &mut [u32], max_symbol: &mut u32, src: &[u8]) -> u32 {
    let mut max_symbol_value = *max_symbol;
    for c in count[..=(max_symbol_value as usize)].iter_mut() {
        *c = 0;
    }
    if src.is_empty() {
        *max_symbol = 0;
        return 0;
    }
    for &b in src {
        count[b as usize] += 1;
    }
    while count[max_symbol_value as usize] == 0 {
        max_symbol_value -= 1;
    }
    *max_symbol = max_symbol_value;
    let mut largest = 0;
    for &c in &count[..=(max_symbol_value as usize)] {
        if c > largest {
            largest = c;
        }
    }
    largest
}

/// C: HIST_count_wksp (hist.c:~165). The result is the same as a plain histogram.
pub fn count_wksp(count: &mut [u32], max_symbol: &mut u32, src: &[u8]) -> Res<usize> {
    let old_max = *max_symbol;
    if src.is_empty() {
        for c in count[..=(old_max as usize)].iter_mut() {
            *c = 0;
        }
        *max_symbol = 0;
        return Ok(0);
    }
    let mut c = [0u32; 256];
    for &b in src {
        c[b as usize] += 1;
    }
    let mut max = 0u32;
    for &v in c.iter() {
        if v > max {
            max = v;
        }
    }
    let mut msv = 255usize;
    while c[msv] == 0 {
        msv -= 1;
    }
    if old_max < 255 && msv as u32 > old_max {
        return Err(ZErr::MaxSymbolValueTooSmall);
    }
    *max_symbol = msv as u32;
    count[..=(old_max as usize)].copy_from_slice(&c[..=(old_max as usize)]);
    Ok(max as usize)
}
