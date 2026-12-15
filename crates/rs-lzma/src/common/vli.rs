//! `common/vli_*.c`: variable-length integers.
use super::types::*;

/// `lzma_vli_decode` in single-call mode (`vli_pos == NULL`).
pub fn lzma_vli_decode_single(vli: &mut u64, input: &[u8], in_pos: &mut usize) -> Ret {
    *vli = 0;
    if *in_pos >= input.len() {
        return Ret::DataError;
    }
    let mut vli_pos = 0usize;
    loop {
        let byte = input[*in_pos];
        *in_pos += 1;
        *vli = vli.wrapping_add(((byte & 0x7F) as u64) << (vli_pos * 7));
        vli_pos += 1;
        if byte & 0x80 == 0 {
            if byte == 0 && vli_pos > 1 {
                return Ret::DataError;
            }
            return Ret::Ok;
        }
        if vli_pos == VLI_BYTES_MAX {
            return Ret::DataError;
        }
        if *in_pos >= input.len() {
            break;
        }
    }
    Ret::DataError
}

/// `lzma_vli_decode` in streaming mode (`vli_pos != NULL`).
pub fn lzma_vli_decode(
    vli: &mut u64,
    vli_pos: &mut usize,
    input: &[u8],
    in_pos: &mut usize,
) -> Ret {
    if *vli_pos == 0 {
        *vli = 0;
    }
    if *vli_pos >= VLI_BYTES_MAX || (*vli >> (*vli_pos * 7)) != 0 {
        return Ret::ProgError;
    }
    if *in_pos >= input.len() {
        return Ret::BufError;
    }
    loop {
        let byte = input[*in_pos];
        *in_pos += 1;
        *vli = vli.wrapping_add(((byte & 0x7F) as u64) << (*vli_pos * 7));
        *vli_pos += 1;
        if byte & 0x80 == 0 {
            if byte == 0 && *vli_pos > 1 {
                return Ret::DataError;
            }
            return Ret::StreamEnd;
        }
        if *vli_pos == VLI_BYTES_MAX {
            return Ret::DataError;
        }
        if *in_pos >= input.len() {
            break;
        }
    }
    Ret::Ok
}

/// `lzma_vli_encode` in single-call mode.
pub fn lzma_vli_encode_single(vli: u64, out: &mut [u8], out_pos: &mut usize) -> Ret {
    if *out_pos >= out.len() {
        return Ret::ProgError;
    }
    if vli > VLI_MAX {
        return Ret::ProgError;
    }
    let mut vli = vli;
    while vli >= 0x80 {
        out[*out_pos] = (vli as u8) | 0x80;
        vli >>= 7;
        *out_pos += 1;
        if *out_pos == out.len() {
            return Ret::ProgError;
        }
    }
    out[*out_pos] = vli as u8;
    *out_pos += 1;
    Ret::Ok
}

/// `lzma_vli_encode` in streaming mode.
pub fn lzma_vli_encode(vli: u64, vli_pos: &mut usize, out: &mut [u8], out_pos: &mut usize) -> Ret {
    if *out_pos >= out.len() {
        return Ret::BufError;
    }
    if *vli_pos >= VLI_BYTES_MAX || vli > VLI_MAX {
        return Ret::ProgError;
    }
    let mut vli = vli >> (*vli_pos * 7);
    while vli >= 0x80 {
        *vli_pos += 1;
        out[*out_pos] = (vli as u8) | 0x80;
        vli >>= 7;
        *out_pos += 1;
        if *out_pos == out.len() {
            return Ret::Ok;
        }
    }
    out[*out_pos] = vli as u8;
    *out_pos += 1;
    *vli_pos += 1;
    Ret::StreamEnd
}

/// `lzma_vli_size`.
pub fn lzma_vli_size(vli: u64) -> u32 {
    if vli > VLI_MAX {
        return 0;
    }
    let mut v = vli;
    let mut i = 0;
    loop {
        v >>= 7;
        i += 1;
        if v == 0 {
            break;
        }
    }
    i
}

/// `lzma_vli_is_valid`.
pub fn lzma_vli_is_valid(v: u64) -> bool {
    v <= VLI_MAX || v == VLI_UNKNOWN
}
