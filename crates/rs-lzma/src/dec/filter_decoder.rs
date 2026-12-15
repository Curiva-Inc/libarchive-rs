//! `common/filter_decoder.c` + `raw_coder` init/memusage from `filter_common.c`.
use super::lz_decoder::LzDecoder;
use super::lzma2_decoder::*;
use super::lzma_decoder::*;
use crate::common::delta::*;
use crate::common::filter_common::*;
use crate::common::simple::{SimpleCoder, SimpleKind};
use crate::common::types::*;
use crate::common::NextCoder;

/// `lzma_filter_decoder_is_supported`.
pub fn lzma_filter_decoder_is_supported(id: u64) -> bool {
    matches!(
        id,
        LZMA_FILTER_LZMA1 | LZMA_FILTER_LZMA2 | LZMA_FILTER_DELTA
    ) || SimpleKind::from_id(id).is_some()
}

/// `lzma_simple_props_decode`.
fn simple_props_decode(props: &[u8]) -> Result<FilterOptions, Ret> {
    if props.is_empty() {
        return Ok(FilterOptions::None);
    }
    if props.len() != 4 {
        return Err(Ret::OptionsError);
    }
    let start_offset = u32::from_le_bytes([props[0], props[1], props[2], props[3]]);
    if start_offset == 0 {
        Ok(FilterOptions::None)
    } else {
        Ok(FilterOptions::Bcj(BcjOptions { start_offset }))
    }
}

/// `lzma_lzma_props_decode`.
fn lzma_props_decode(props: &[u8]) -> Result<FilterOptions, Ret> {
    if props.len() != 5 {
        return Err(Ret::OptionsError);
    }
    let mut opt = LzmaOptions::default();
    if lzma_lzma_lclppb_decode(&mut opt, props[0]) {
        return Err(Ret::OptionsError);
    }
    opt.dict_size = u32::from_le_bytes([props[1], props[2], props[3], props[4]]);
    opt.preset_dict = Vec::new();
    Ok(FilterOptions::Lzma(opt))
}

/// `lzma_properties_decode`: the filter `id` plus its encoded properties -> options.
pub fn lzma_properties_decode(id: u64, props: &[u8]) -> Result<Filter, Ret> {
    let options = match id {
        LZMA_FILTER_LZMA1 => lzma_props_decode(props)?,
        LZMA_FILTER_LZMA2 => FilterOptions::Lzma(lzma_lzma2_props_decode(props)?),
        LZMA_FILTER_DELTA => FilterOptions::Delta(lzma_delta_props_decode(props)?),
        _ if SimpleKind::from_id(id).is_some() => simple_props_decode(props)?,
        _ => return Err(Ret::OptionsError),
    };
    Ok(Filter { id, options })
}

fn lzma_opts(f: &Filter) -> Result<&LzmaOptions, Ret> {
    match &f.options {
        FilterOptions::Lzma(o) => Ok(o),
        _ => Err(Ret::ProgError),
    }
}

/// `lzma_raw_decoder_init`: builds the decoder chain (`filters[0]` is the outermost coder).
pub fn lzma_raw_decoder_init(filters: &[Filter]) -> Result<Box<dyn NextCoder>, Ret> {
    let count = lzma_validate_chain(filters)?;
    init_chain(&filters[..count])
}

fn init_chain(filters: &[Filter]) -> Result<Box<dyn NextCoder>, Ret> {
    let f = &filters[0];
    match f.id {
        LZMA_FILTER_LZMA1 => {
            let o = lzma_opts(f)?;
            if !crate::common::lzma_common::is_lclppb_valid(o) {
                return Err(Ret::ProgError);
            }
            // LZMA1 in a raw chain: unknown uncompressed size, end marker allowed.
            Ok(Box::new(LzDecoder::new(LzmaDecoder::new(
                o,
                VLI_UNKNOWN,
                true,
            ))))
        }
        LZMA_FILTER_LZMA2 => {
            let o = lzma_opts(f)?;
            Ok(Box::new(LzDecoder::new(Lzma2Decoder::new(o))))
        }
        LZMA_FILTER_DELTA => {
            let o = match &f.options {
                FilterOptions::Delta(d) => Some(d),
                _ => None,
            };
            if lzma_delta_coder_memusage(o) == u64::MAX {
                return Err(Ret::OptionsError);
            }
            let next = init_chain(&filters[1..])?;
            Ok(Box::new(DeltaDecoder::new(o, next)?))
        }
        id => {
            let kind = SimpleKind::from_id(id).ok_or(Ret::OptionsError)?;
            let o = match &f.options {
                FilterOptions::Bcj(b) => Some(b),
                _ => None,
            };
            // `lzma_simple_coder_init` checks the start offset before initialising the next coder.
            let (_, alignment) = kind.params();
            if let Some(b) = o {
                if b.start_offset & (alignment - 1) != 0 {
                    return Err(Ret::OptionsError);
                }
            }
            let next = init_chain(&filters[1..])?;
            Ok(Box::new(SimpleCoder::new(kind, o, false, next)?))
        }
    }
}

/// `lzma_raw_decoder_memusage` (and `lzma_raw_coder_memusage`).
pub fn lzma_raw_decoder_memusage(filters: &[Filter]) -> u64 {
    let count = match lzma_validate_chain(filters) {
        Ok(c) => c,
        Err(_) => return u64::MAX,
    };
    let mut total = 0u64;
    for f in &filters[..count] {
        let usage = match f.id {
            LZMA_FILTER_LZMA1 => match &f.options {
                FilterOptions::Lzma(o) => lzma_lzma_decoder_memusage(o),
                _ => return u64::MAX,
            },
            LZMA_FILTER_LZMA2 => match &f.options {
                FilterOptions::Lzma(o) => lzma_lzma2_decoder_memusage(o),
                _ => return u64::MAX,
            },
            LZMA_FILTER_DELTA => match &f.options {
                FilterOptions::Delta(d) => lzma_delta_coder_memusage(Some(d)),
                _ => lzma_delta_coder_memusage(None),
            },
            id if SimpleKind::from_id(id).is_some() => 1024,
            _ => return u64::MAX,
        };
        if usage == u64::MAX {
            return u64::MAX;
        }
        total += usage;
    }
    total + LZMA_MEMUSAGE_BASE
}

/// `lzma_easy_decoder_memusage`.
pub fn lzma_easy_decoder_memusage(preset: u32) -> u64 {
    match crate::common::presets::easy_preset(preset) {
        None => u32::MAX as u64,
        Some(o) => lzma_raw_decoder_memusage(&[Filter {
            id: LZMA_FILTER_LZMA2,
            options: FilterOptions::Lzma(o),
        }]),
    }
}
