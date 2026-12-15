//! `lzma_encoder_presets.c` / `easy_preset.c`.
use super::types::*;

/// `lzma_lzma_preset`: returns `true` on error (as the C does), fills `options` on success.
pub fn lzma_lzma_preset(options: &mut LzmaOptions, preset: u32) -> bool {
    let level = preset & LZMA_PRESET_LEVEL_MASK;
    let flags = preset & !LZMA_PRESET_LEVEL_MASK;
    let supported_flags = LZMA_PRESET_EXTREME;
    if level > 9 || (flags & !supported_flags) != 0 {
        return true;
    }
    options.preset_dict = Vec::new();
    options.lc = LZMA_LC_DEFAULT;
    options.lp = LZMA_LP_DEFAULT;
    options.pb = LZMA_PB_DEFAULT;
    const DICT_POW2: [u8; 10] = [18, 20, 21, 22, 22, 23, 23, 24, 25, 26];
    options.dict_size = 1u32 << DICT_POW2[level as usize];
    if level <= 3 {
        options.mode = Mode::Fast;
        options.mf = if level == 0 {
            MatchFinder::Hc3
        } else {
            MatchFinder::Hc4
        };
        options.nice_len = if level <= 1 { 128 } else { 273 };
        const DEPTHS: [u32; 4] = [4, 8, 24, 48];
        options.depth = DEPTHS[level as usize];
    } else {
        options.mode = Mode::Normal;
        options.mf = MatchFinder::Bt4;
        options.nice_len = if level == 4 {
            16
        } else if level == 5 {
            32
        } else {
            64
        };
        options.depth = 0;
    }
    if flags & LZMA_PRESET_EXTREME != 0 {
        options.mode = Mode::Normal;
        options.mf = MatchFinder::Bt4;
        if level == 3 || level == 5 {
            options.nice_len = 192;
            options.depth = 0;
        } else {
            options.nice_len = 273;
            options.depth = 512;
        }
    }
    false
}

/// `lzma_easy_preset`'s option-filling half: `Some(options)` or `None` when the preset is invalid.
pub fn easy_preset(preset: u32) -> Option<LzmaOptions> {
    let mut o = LzmaOptions {
        dict_size: 0,
        preset_dict: Vec::new(),
        lc: 0,
        lp: 0,
        pb: 0,
        mode: Mode::Normal,
        nice_len: 0,
        mf: MatchFinder::Bt4,
        depth: 0,
    };
    if lzma_lzma_preset(&mut o, preset) {
        None
    } else {
        Some(o)
    }
}
