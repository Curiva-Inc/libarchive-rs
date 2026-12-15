//! The leaf utility modules of the `archive` crate, included by path so they
//! can be tested (against the original C, see `build.rs`) independently of
//! the crate skeleton.  Keep this list in sync with `crates/archive/src`.
#![allow(dead_code)]

#[path = "../../archive/src/cmdline.rs"]
pub mod cmdline;
#[path = "../../archive/src/crc32.rs"]
pub mod crc32;
#[path = "../../archive/src/endian.rs"]
pub mod endian;
#[path = "../../archive/src/getdate.rs"]
pub mod getdate;
#[path = "../../archive/src/pathmatch.rs"]
pub mod pathmatch;
#[path = "../../archive/src/ppmd8.rs"]
pub mod ppmd8;
#[path = "../../archive/src/ppmd7.rs"]
pub mod ppmd7;
#[path = "../../archive/src/ppmd_util.rs"]
pub mod ppmd_util;
#[path = "../../archive/src/random.rs"]
pub mod random;
#[path = "../../archive/src/rb.rs"]
pub mod rb;
#[path = "../../archive/src/time.rs"]
pub mod time;
#[path = "../../archive/src/xattr_names.rs"]
pub mod xattr_names;
