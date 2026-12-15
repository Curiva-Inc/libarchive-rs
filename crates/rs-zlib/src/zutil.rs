// C: zutil.h / zutil.c (internal constants and the error message table shared by deflate and inflate).

pub const MIN_MATCH: usize = 3;
pub const MAX_MATCH: usize = 258;
pub const STORED_BLOCK: i32 = 0;
pub const STATIC_TREES: i32 = 1;
pub const DYN_TREES: i32 = 2;
/// preset dictionary flag in zlib header
pub const PRESET_DICT: u32 = 0x20;
/// OS_CODE of a Unix build (what the oracle's gzip header writes)
pub const OS_CODE: u8 = 3;

// C: zutil.c:z_errmsg
const Z_ERRMSG: [&str; 10] = [
    "need dictionary",      // Z_NEED_DICT       2
    "stream end",           // Z_STREAM_END      1
    "",                     // Z_OK              0
    "file error",           // Z_ERRNO         (-1)
    "stream error",         // Z_STREAM_ERROR  (-2)
    "data error",           // Z_DATA_ERROR    (-3)
    "insufficient memory",  // Z_MEM_ERROR     (-4)
    "buffer error",         // Z_BUF_ERROR     (-5)
    "incompatible version", // Z_VERSION_ERROR (-6)
    "",
];

/// C: `ERR_MSG(err)` = `z_errmsg[Z_NEED_DICT - err]`
pub fn err_msg(err: i32) -> &'static str {
    Z_ERRMSG
        .get((2 - err) as usize)
        .copied()
        .unwrap_or("")
}

/// C: `zlibVersion()`
pub const ZLIB_VERSION: &str = "1.3.1";
