//! Reader wrapper (bodies filled in by the following commit).
use crate::types::*;

/// Read a whole archive from memory with the C library and record everything observable.
pub fn read_archive(_bytes: &[u8], _opts: &ReadOptions) -> ReadReport {
    todo!("read_archive")
}

/// `archive_version_details()` of the oracle build.
pub fn version_details() -> String {
    todo!("version_details")
}
