//! `check/check.c`: check type queries and the running check state.
use super::crc32::lzma_crc32;
use super::crc64::lzma_crc64;
use super::sha256::Sha256;
use super::types::*;

/// `lzma_check_is_supported`.
pub fn lzma_check_is_supported(t: Check) -> bool {
    matches!(t.0, 0 | 1 | 4 | 10)
}

/// `lzma_check_size`: `u32::MAX` for ids above 15.
pub fn lzma_check_size(t: Check) -> u32 {
    const SIZES: [u8; 16] = [0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64];
    if t.0 > CHECK_ID_MAX {
        u32::MAX
    } else {
        SIZES[t.0 as usize] as u32
    }
}

/// `lzma_check_state`.
#[derive(Clone)]
pub struct CheckState {
    pub crc32: u32,
    pub crc64: u64,
    pub sha256: Sha256,
    /// `buffer` after `lzma_check_finish` (little-endian digest, 64 bytes max).
    pub buffer: [u8; 64],
}

impl CheckState {
    /// `lzma_check_init`.
    pub fn new(t: Check) -> Self {
        let mut s = CheckState {
            crc32: 0,
            crc64: 0,
            sha256: Sha256::new(),
            buffer: [0; 64],
        };
        s.init(t);
        s
    }
    pub fn init(&mut self, t: Check) {
        match t {
            Check::CRC32 => self.crc32 = 0,
            Check::CRC64 => self.crc64 = 0,
            Check::SHA256 => self.sha256 = Sha256::new(),
            _ => {}
        }
    }
    /// `lzma_check_update`.
    pub fn update(&mut self, t: Check, buf: &[u8]) {
        match t {
            Check::CRC32 => self.crc32 = lzma_crc32(buf, self.crc32),
            Check::CRC64 => self.crc64 = lzma_crc64(buf, self.crc64),
            Check::SHA256 => self.sha256.update(buf),
            _ => {}
        }
    }
    /// `lzma_check_finish`.
    pub fn finish(&mut self, t: Check) {
        match t {
            Check::CRC32 => self.buffer[..4].copy_from_slice(&self.crc32.to_le_bytes()),
            Check::CRC64 => self.buffer[..8].copy_from_slice(&self.crc64.to_le_bytes()),
            Check::SHA256 => {
                let d = self.sha256.finish();
                self.buffer[..32].copy_from_slice(&d);
            }
            _ => {}
        }
    }
}
