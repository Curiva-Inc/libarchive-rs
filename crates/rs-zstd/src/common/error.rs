//! Error codes and strings (C: lib/zstd_errors.h, lib/common/error_private.[ch]).
//!
//! Rust API functions return `Result<_, ErrorCode>`. The C convention (a `size_t` holding
//! `-(code)`) is provided by `ErrorCode::to_size_t`, `is_error`, `get_error_code`, `get_error_name`.

/// C: `ZSTD_ErrorCode` with the exact numeric values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ErrorCode {
    NoError = 0,
    Generic = 1,
    PrefixUnknown = 10,
    VersionUnsupported = 12,
    FrameParameterUnsupported = 14,
    FrameParameterWindowTooLarge = 16,
    CorruptionDetected = 20,
    ChecksumWrong = 22,
    LiteralsHeaderWrong = 24,
    DictionaryCorrupted = 30,
    DictionaryWrong = 32,
    DictionaryCreationFailed = 34,
    ParameterUnsupported = 40,
    ParameterCombinationUnsupported = 41,
    ParameterOutOfBound = 42,
    TableLogTooLarge = 44,
    MaxSymbolValueTooLarge = 46,
    MaxSymbolValueTooSmall = 48,
    StabilityConditionNotRespected = 50,
    StageWrong = 60,
    InitMissing = 62,
    MemoryAllocation = 64,
    WorkSpaceTooSmall = 66,
    DstSizeTooSmall = 70,
    SrcSizeWrong = 72,
    DstBufferNull = 74,
    NoForwardProgressDestFull = 80,
    NoForwardProgressInputEmpty = 82,
    FrameIndexTooLarge = 100,
    SeekableIo = 102,
    DstBufferWrong = 104,
    SrcBufferWrong = 105,
    SequenceProducerFailed = 106,
    ExternalSequencesInvalid = 107,
    MaxCode = 120,
}

/// Result alias used across the crate.
pub type ZResult<T> = Result<T, ErrorCode>;

/// C: `ZSTD_error_maxCode` as used by `ERR_isError`.
pub const ERROR_MAX_CODE: usize = 120;

impl ErrorCode {
    /// Numeric `ZSTD_ErrorCode` value.
    pub fn code(self) -> u32 {
        self as u32
    }

    /// Reverse of `code()`; `None` for numbers that are not an enumerator.
    pub fn from_code(c: u32) -> Option<ErrorCode> {
        use ErrorCode::*;
        Some(match c {
            0 => NoError,
            1 => Generic,
            10 => PrefixUnknown,
            12 => VersionUnsupported,
            14 => FrameParameterUnsupported,
            16 => FrameParameterWindowTooLarge,
            20 => CorruptionDetected,
            22 => ChecksumWrong,
            24 => LiteralsHeaderWrong,
            30 => DictionaryCorrupted,
            32 => DictionaryWrong,
            34 => DictionaryCreationFailed,
            40 => ParameterUnsupported,
            41 => ParameterCombinationUnsupported,
            42 => ParameterOutOfBound,
            44 => TableLogTooLarge,
            46 => MaxSymbolValueTooLarge,
            48 => MaxSymbolValueTooSmall,
            50 => StabilityConditionNotRespected,
            60 => StageWrong,
            62 => InitMissing,
            64 => MemoryAllocation,
            66 => WorkSpaceTooSmall,
            70 => DstSizeTooSmall,
            72 => SrcSizeWrong,
            74 => DstBufferNull,
            80 => NoForwardProgressDestFull,
            82 => NoForwardProgressInputEmpty,
            100 => FrameIndexTooLarge,
            102 => SeekableIo,
            104 => DstBufferWrong,
            105 => SrcBufferWrong,
            106 => SequenceProducerFailed,
            107 => ExternalSequencesInvalid,
            120 => MaxCode,
            _ => return None,
        })
    }

    /// C: `ERR_getErrorString` / `ZSTD_getErrorString` (exact text).
    pub fn name(self) -> &'static str {
        use ErrorCode::*;
        match self {
            NoError => "No error detected",
            Generic => "Error (generic)",
            PrefixUnknown => "Unknown frame descriptor",
            VersionUnsupported => "Version not supported",
            FrameParameterUnsupported => "Unsupported frame parameter",
            FrameParameterWindowTooLarge => "Frame requires too much memory for decoding",
            CorruptionDetected => "Data corruption detected",
            ChecksumWrong => "Restored data doesn't match checksum",
            LiteralsHeaderWrong => "Header of Literals' block doesn't respect format specification",
            ParameterUnsupported => "Unsupported parameter",
            ParameterCombinationUnsupported => "Unsupported combination of parameters",
            ParameterOutOfBound => "Parameter is out of bound",
            InitMissing => "Context should be init first",
            MemoryAllocation => "Allocation error : not enough memory",
            WorkSpaceTooSmall => "workSpace buffer is not large enough",
            StageWrong => "Operation not authorized at current processing stage",
            TableLogTooLarge => "tableLog requires too much memory : unsupported",
            MaxSymbolValueTooLarge => "Unsupported max Symbol Value : too large",
            MaxSymbolValueTooSmall => "Specified maxSymbolValue is too small",
            StabilityConditionNotRespected => "pledged buffer stability condition is not respected",
            DictionaryCorrupted => "Dictionary is corrupted",
            DictionaryWrong => "Dictionary mismatch",
            DictionaryCreationFailed => "Cannot create Dictionary from provided samples",
            DstSizeTooSmall => "Destination buffer is too small",
            SrcSizeWrong => "Src size is incorrect",
            DstBufferNull => "Operation on NULL destination buffer",
            NoForwardProgressDestFull => {
                "Operation made no progress over multiple calls, due to output buffer being full"
            }
            NoForwardProgressInputEmpty => {
                "Operation made no progress over multiple calls, due to input being empty"
            }
            FrameIndexTooLarge => "Frame index is too large",
            SeekableIo => "An I/O error occurred when reading/seeking",
            DstBufferWrong => "Destination buffer is wrong",
            SrcBufferWrong => "Source buffer is wrong",
            SequenceProducerFailed => {
                "Block-level external sequence producer returned an error code"
            }
            ExternalSequencesInvalid => "External sequences are not valid",
            MaxCode => "Unspecified error code",
        }
    }

    /// C: `ERROR(name)` = `(size_t)-code`.
    pub fn to_size_t(self) -> usize {
        0usize.wrapping_sub(self as usize)
    }
}

impl core::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::error::Error for ErrorCode {}

/// C: `ZSTD_isError(code)` on a `size_t` return value.
pub fn is_error(code: usize) -> bool {
    code > 0usize.wrapping_sub(ERROR_MAX_CODE)
}

/// C: `ZSTD_getErrorCode(functionResult)` returned as a raw number (0 when not an error).
pub fn get_error_code_raw(code: usize) -> u32 {
    if !is_error(code) {
        0
    } else {
        0usize.wrapping_sub(code) as u32
    }
}

/// C: `ZSTD_getErrorCode`; raw numbers without an enumerator map to `None`.
pub fn get_error_code(code: usize) -> Option<ErrorCode> {
    ErrorCode::from_code(get_error_code_raw(code))
}

/// C: `ZSTD_getErrorName(code)` for a `size_t` return value (non-errors map to "No error detected",
/// unknown raw codes to "Unspecified error code").
pub fn get_error_name(code: usize) -> &'static str {
    match get_error_code(code) {
        Some(e) => e.name(),
        None => "Unspecified error code",
    }
}

/// C: `ZSTD_getErrorString(ZSTD_ErrorCode)` for a raw numeric code.
pub fn get_error_string(code: u32) -> &'static str {
    match ErrorCode::from_code(code) {
        Some(e) => e.name(),
        None => "Unspecified error code",
    }
}

/// Convert a `ZResult<usize>` to the C `size_t` encoding (for differential tests).
pub fn result_to_size_t(r: ZResult<usize>) -> usize {
    match r {
        Ok(v) => v,
        Err(e) => e.to_size_t(),
    }
}
