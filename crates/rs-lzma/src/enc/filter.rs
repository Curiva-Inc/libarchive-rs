//! Filter chains: C: liblzma/common/filter_common.c, filter_encoder.c
use super::delta::{lzma_delta_coder_memusage, lzma_delta_props_encode, DeltaCoder};
use super::lz::{LzEncoder, LZMA_MEMUSAGE_BASE};
use super::lzma::{lzma_lzma_encoder_init, lzma_lzma_encoder_memusage, lzma_lzma_props_encode};
use super::lzma2::{
    lzma_lzma2_block_size, lzma_lzma2_encoder_init, lzma_lzma2_encoder_memusage, lzma_lzma2_props_encode,
};
use super::simple::SimpleCoder;
use crate::common::types::*;
use crate::common::NextCoder;

/// An encoder in a chain whose `next` can be attached after creation.
pub trait ChainEncoder: NextCoder {
    fn set_next(&mut self, next: Box<dyn NextCoder>);
}

impl ChainEncoder for LzEncoder {
    fn set_next(&mut self, next: Box<dyn NextCoder>) {
        self.next = Some(next);
    }
}
impl ChainEncoder for SimpleCoder {
    fn set_next(&mut self, next: Box<dyn NextCoder>) {
        SimpleCoder::set_next(self, next)
    }
}
impl ChainEncoder for DeltaCoder {
    fn set_next(&mut self, next: Box<dyn NextCoder>) {
        DeltaCoder::set_next(self, next)
    }
}

struct Features {
    id: u64,
    non_last_ok: bool,
    last_ok: bool,
    changes_size: bool,
}

const FEATURES: [Features; 10] = [
    Features { id: LZMA_FILTER_LZMA1, non_last_ok: false, last_ok: true, changes_size: true },
    Features { id: LZMA_FILTER_LZMA2, non_last_ok: false, last_ok: true, changes_size: true },
    Features { id: LZMA_FILTER_X86, non_last_ok: true, last_ok: false, changes_size: false },
    Features { id: LZMA_FILTER_POWERPC, non_last_ok: true, last_ok: false, changes_size: false },
    Features { id: LZMA_FILTER_IA64, non_last_ok: true, last_ok: false, changes_size: false },
    Features { id: LZMA_FILTER_ARM, non_last_ok: true, last_ok: false, changes_size: false },
    Features { id: LZMA_FILTER_ARMTHUMB, non_last_ok: true, last_ok: false, changes_size: false },
    Features { id: LZMA_FILTER_ARM64, non_last_ok: true, last_ok: false, changes_size: false },
    Features { id: LZMA_FILTER_SPARC, non_last_ok: true, last_ok: false, changes_size: false },
    Features { id: LZMA_FILTER_DELTA, non_last_ok: true, last_ok: false, changes_size: false },
];

/// `lzma_filter_encoder_is_supported`.
pub fn lzma_filter_encoder_is_supported(id: u64) -> bool {
    FEATURES.iter().any(|f| f.id == id)
}

// C: filter_common.c:lzma_validate_chain. `Ok(count)`.
pub fn lzma_validate_chain(filters: &[Filter]) -> Result<usize, Ret> {
    if filters.is_empty() {
        return Err(Ret::ProgError);
    }
    let mut changes_size_count = 0usize;
    let mut non_last_ok = true;
    let mut last_ok = false;
    for f in filters {
        let Some(feat) = FEATURES.iter().find(|x| x.id == f.id) else {
            return Err(Ret::OptionsError);
        };
        if !non_last_ok {
            return Err(Ret::OptionsError);
        }
        non_last_ok = feat.non_last_ok;
        last_ok = feat.last_ok;
        changes_size_count += feat.changes_size as usize;
    }
    if filters.len() > FILTERS_MAX || !last_ok || changes_size_count > 3 {
        return Err(Ret::OptionsError);
    }
    Ok(filters.len())
}

fn lzma_opts(f: &Filter) -> Option<&LzmaOptions> {
    match &f.options {
        FilterOptions::Lzma(o) => Some(o),
        _ => None,
    }
}

/// Per-filter `memusage` (`None` = the filter has no memusage function: 1 KiB).
fn filter_memusage(f: &Filter) -> Option<u64> {
    match f.id {
        LZMA_FILTER_LZMA1 => Some(lzma_opts(f).map_or(u64::MAX, lzma_lzma_encoder_memusage)),
        LZMA_FILTER_LZMA2 => Some(lzma_opts(f).map_or(u64::MAX, lzma_lzma2_encoder_memusage)),
        LZMA_FILTER_DELTA => Some(lzma_delta_coder_memusage(&f.options)),
        _ => None,
    }
}

// C: filter_common.c:lzma_raw_coder_memusage / filter_encoder.c:lzma_raw_encoder_memusage
pub fn lzma_raw_encoder_memusage(filters: &[Filter]) -> u64 {
    if lzma_validate_chain(filters).is_err() {
        return u64::MAX;
    }
    let mut total = 0u64;
    for f in filters {
        match filter_memusage(f) {
            None => total += 1024,
            Some(u) => {
                if u == u64::MAX {
                    return u64::MAX;
                }
                total += u;
            }
        }
    }
    total + LZMA_MEMUSAGE_BASE
}

/// C: filter_encoder.c:lzma_mt_block_size
pub fn lzma_mt_block_size(filters: &[Filter]) -> u64 {
    let mut max = 0u64;
    for f in filters {
        if f.id == LZMA_FILTER_LZMA2 {
            let size = lzma_opts(f).map_or(0, lzma_lzma2_block_size);
            if size == 0 {
                return 0;
            }
            if size > max {
                max = size;
            }
        }
    }
    max
}

// C: filter_encoder.c:lzma_properties_size
pub fn lzma_properties_size(filter: &Filter) -> Result<u32, Ret> {
    match filter.id {
        LZMA_FILTER_LZMA1 => Ok(5),
        LZMA_FILTER_LZMA2 => Ok(1),
        LZMA_FILTER_DELTA => Ok(1),
        LZMA_FILTER_X86 | LZMA_FILTER_POWERPC | LZMA_FILTER_IA64 | LZMA_FILTER_ARM | LZMA_FILTER_ARMTHUMB
        | LZMA_FILTER_ARM64 | LZMA_FILTER_SPARC => Ok(match &filter.options {
            FilterOptions::Bcj(o) if o.start_offset != 0 => 4,
            _ => 0,
        }),
        id => Err(if id <= VLI_MAX { Ret::OptionsError } else { Ret::ProgError }),
    }
}

// C: filter_encoder.c:lzma_properties_encode. `props` must be large enough.
pub fn lzma_properties_encode(filter: &Filter, props: &mut [u8]) -> Ret {
    match filter.id {
        LZMA_FILTER_LZMA1 => match lzma_opts(filter) {
            Some(o) => lzma_lzma_props_encode(o, props),
            None => Ret::ProgError,
        },
        LZMA_FILTER_LZMA2 => match lzma_opts(filter) {
            Some(o) => lzma_lzma2_props_encode(o, props),
            None => Ret::ProgError,
        },
        LZMA_FILTER_DELTA => lzma_delta_props_encode(&filter.options, props),
        LZMA_FILTER_X86 | LZMA_FILTER_POWERPC | LZMA_FILTER_IA64 | LZMA_FILTER_ARM | LZMA_FILTER_ARMTHUMB
        | LZMA_FILTER_ARM64 | LZMA_FILTER_SPARC => {
            if let FilterOptions::Bcj(o) = &filter.options {
                if o.start_offset != 0 {
                    props[..4].copy_from_slice(&o.start_offset.to_le_bytes());
                }
            }
            Ret::Ok
        }
        _ => Ret::ProgError,
    }
}

/// Creates one encoder of a chain (its `next` is attached by the caller).
fn init_one(f: &Filter) -> Result<Box<dyn ChainEncoder>, Ret> {
    match f.id {
        LZMA_FILTER_LZMA1 => {
            let o = lzma_opts(f).ok_or(Ret::ProgError)?;
            Ok(Box::new(lzma_lzma_encoder_init(o, None)?))
        }
        LZMA_FILTER_LZMA2 => {
            let o = lzma_opts(f).ok_or(Ret::ProgError)?;
            Ok(Box::new(lzma_lzma2_encoder_init(o, None)?))
        }
        LZMA_FILTER_DELTA => Ok(Box::new(DeltaCoder::new(&f.options)?)),
        LZMA_FILTER_X86 | LZMA_FILTER_POWERPC | LZMA_FILTER_IA64 | LZMA_FILTER_ARM | LZMA_FILTER_ARMTHUMB
        | LZMA_FILTER_ARM64 | LZMA_FILTER_SPARC => Ok(Box::new(SimpleCoder::new(f.id, &f.options, true)?)),
        _ => Err(Ret::OptionsError),
    }
}

fn init_chain(filters: &[Filter]) -> Result<Box<dyn ChainEncoder>, Ret> {
    // The coder chain is the reverse of the filter list: the last filter is the outermost coder.
    let (last, rest) = filters.split_last().expect("validated chain is non-empty");
    let mut coder = init_one(last)?;
    if !rest.is_empty() {
        let inner = init_chain(rest)?;
        coder.set_next(inner);
    }
    Ok(coder)
}

// C: filter_common.c:lzma_raw_coder_init (encoder) / filter_encoder.c:lzma_raw_encoder_init
pub fn lzma_raw_encoder_init(filters: &[Filter]) -> Result<Box<dyn NextCoder>, Ret> {
    lzma_validate_chain(filters)?;
    let c = init_chain(filters)?;
    Ok(c)
}
