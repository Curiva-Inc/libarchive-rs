//! `common/filter_common.c`: chain validation and the filter feature table.
use super::types::*;

/// `LZMA_MEMUSAGE_BASE`.
pub const LZMA_MEMUSAGE_BASE: u64 = 1 << 15;

struct Features {
    id: u64,
    non_last_ok: bool,
    last_ok: bool,
    changes_size: bool,
}

const fn f(id: u64, non_last_ok: bool, last_ok: bool, changes_size: bool) -> Features {
    Features {
        id,
        non_last_ok,
        last_ok,
        changes_size,
    }
}

static FEATURES: [Features; 11] = [
    f(LZMA_FILTER_LZMA1, false, true, true),
    f(LZMA_FILTER_LZMA2, false, true, true),
    f(LZMA_FILTER_X86, true, false, false),
    f(LZMA_FILTER_POWERPC, true, false, false),
    f(LZMA_FILTER_IA64, true, false, false),
    f(LZMA_FILTER_ARM, true, false, false),
    f(LZMA_FILTER_ARMTHUMB, true, false, false),
    f(LZMA_FILTER_ARM64, true, false, false),
    f(LZMA_FILTER_SPARC, true, false, false),
    f(LZMA_FILTER_DELTA, true, false, false),
    f(LZMA_VLI_UNKNOWN_ID, false, false, false),
];
const LZMA_VLI_UNKNOWN_ID: u64 = u64::MAX;

/// `lzma_validate_chain` over a chain without the `LZMA_VLI_UNKNOWN` terminator. `Ok(count)` or the error code.
pub fn lzma_validate_chain(filters: &[Filter]) -> Result<usize, Ret> {
    if filters.is_empty() || filters[0].id == VLI_UNKNOWN {
        return Err(Ret::ProgError);
    }
    let mut changes_size_count = 0;
    let mut non_last_ok = true;
    #[allow(unused_assignments)]
    let mut last_ok = false;
    let mut i = 0;
    loop {
        let feat = match FEATURES.iter().find(|x| x.id == filters[i].id) {
            Some(x) if x.id != VLI_UNKNOWN => x,
            _ => return Err(Ret::OptionsError),
        };
        if !non_last_ok {
            return Err(Ret::OptionsError);
        }
        non_last_ok = feat.non_last_ok;
        last_ok = feat.last_ok;
        changes_size_count += feat.changes_size as usize;
        i += 1;
        if i >= filters.len() || filters[i].id == VLI_UNKNOWN {
            break;
        }
    }
    if i > FILTERS_MAX || !last_ok || changes_size_count > 3 {
        return Err(Ret::OptionsError);
    }
    Ok(i)
}
