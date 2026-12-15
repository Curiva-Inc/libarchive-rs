//! Definitions shared by the PPMd var.H (`ppmd7`) and var.I (`ppmd8`) codecs.
//!
//! C: libarchive/archive_ppmd_private.h (the part of 7-Zip's `Types.h` /
//! `Ppmd.h` that both models use).

/// `PPMD_INT_BITS`
pub const PPMD_INT_BITS: u32 = 7;
/// `PPMD_PERIOD_BITS`
pub const PPMD_PERIOD_BITS: u32 = 7;
/// `PPMD_BIN_SCALE`
pub const PPMD_BIN_SCALE: u32 = 1 << (PPMD_INT_BITS + PPMD_PERIOD_BITS);

pub const PPMD_N1: usize = 4;
pub const PPMD_N2: usize = 4;
pub const PPMD_N3: usize = 4;
pub const PPMD_N4: usize = (128 + 3 - PPMD_N1 - 2 * PPMD_N2 - 3 * PPMD_N3) / 4;
/// `PPMD_NUM_INDEXES`
pub const PPMD_NUM_INDEXES: usize = PPMD_N1 + PPMD_N2 + PPMD_N3 + PPMD_N4;

/// Size in bytes of one allocation unit of the model memory (`UNIT_SIZE`).
pub const UNIT_SIZE: u32 = 12;
/// Size in bytes of a `CPpmd_State` (symbol, freq, successor low/high).
pub const STATE_SIZE: u32 = 6;

// C: PPMD_GET_MEAN_SPEC / PPMD_GET_MEAN
#[inline]
pub fn ppmd_get_mean(summ: u32) -> u32 {
    (summ.wrapping_add(1 << (PPMD_PERIOD_BITS - 2))) >> PPMD_PERIOD_BITS
}

/// `PPMD_UPDATE_PROB_0`
#[inline]
pub fn ppmd_update_prob_0(prob: u32) -> u32 {
    prob.wrapping_add(1 << PPMD_INT_BITS)
        .wrapping_sub(ppmd_get_mean(prob))
}

/// `PPMD_UPDATE_PROB_1`
#[inline]
pub fn ppmd_update_prob_1(prob: u32) -> u32 {
    prob.wrapping_sub(ppmd_get_mean(prob))
}

/// SEE-contexts for PPM-contexts with masked symbols (`CPpmd_See`).
#[derive(Debug, Clone, Copy, Default)]
pub struct PpmdSee {
    /// Freq
    pub summ: u16,
    /// Speed of Freq change; low Shift is for fast change.
    pub shift: u8,
    /// Count to next change of Shift.
    pub count: u8,
}

impl PpmdSee {
    /// `Ppmd_See_Update`
    #[inline]
    pub fn update(&mut self) {
        if u32::from(self.shift) < PPMD_PERIOD_BITS {
            self.count = self.count.wrapping_sub(1);
            if self.count == 0 {
                self.summ = self.summ.wrapping_shl(1);
                self.count = (3u32 << self.shift) as u8;
                self.shift += 1;
            }
        }
    }
}

/// `IByteIn`: reads one byte, returns 0 in case of EOF or error.
pub trait ByteIn {
    fn read_byte(&mut self) -> u8;
}

/// `IByteOut`
pub trait ByteOut {
    fn write_byte(&mut self, b: u8);
}

impl<T: ByteIn + ?Sized> ByteIn for &mut T {
    fn read_byte(&mut self) -> u8 {
        (**self).read_byte()
    }
}

impl<T: ByteOut + ?Sized> ByteOut for &mut T {
    fn write_byte(&mut self, b: u8) {
        (**self).write_byte(b)
    }
}

/// A `ByteIn` over a byte slice (0 after the end).
pub struct SliceIn<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> SliceIn<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        SliceIn { data, pos: 0 }
    }
}

impl ByteIn for SliceIn<'_> {
    fn read_byte(&mut self) -> u8 {
        let b = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos = self.pos.saturating_add(1);
        b
    }
}

impl ByteOut for Vec<u8> {
    fn write_byte(&mut self, b: u8) {
        self.push(b);
    }
}

/// The byte arena shared by both models: little-endian field accessors on
/// offsets (the C uses `Base + offset` pointers, offset 0 meaning NULL).
pub(crate) struct Arena {
    pub mem: Vec<u8>,
}

impl Arena {
    #[inline]
    pub fn r8(&self, o: u32) -> u32 {
        u32::from(self.mem[o as usize])
    }
    #[inline]
    pub fn w8(&mut self, o: u32, v: u32) {
        self.mem[o as usize] = v as u8;
    }
    #[inline]
    pub fn r16(&self, o: u32) -> u32 {
        let o = o as usize;
        u32::from(u16::from_le_bytes([self.mem[o], self.mem[o + 1]]))
    }
    #[inline]
    pub fn w16(&mut self, o: u32, v: u32) {
        let o = o as usize;
        self.mem[o..o + 2].copy_from_slice(&(v as u16).to_le_bytes());
    }
    #[inline]
    pub fn r32(&self, o: u32) -> u32 {
        let o = o as usize;
        u32::from_le_bytes([
            self.mem[o],
            self.mem[o + 1],
            self.mem[o + 2],
            self.mem[o + 3],
        ])
    }
    #[inline]
    pub fn w32(&mut self, o: u32, v: u32) {
        let o = o as usize;
        self.mem[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    /// Copy `n` bytes (`memmove`).
    #[inline]
    pub fn copy(&mut self, dst: u32, src: u32, n: u32) {
        let (d, s, n) = (dst as usize, src as usize, n as usize);
        self.mem.copy_within(s..s + n, d);
    }
}

/// Allocate `n` zeroed bytes; `None` if the allocation cannot be satisfied.
pub(crate) fn alloc_zeroed_vec(n: usize) -> Option<Vec<u8>> {
    if n > isize::MAX as usize {
        return None;
    }
    // Probe that the allocator can satisfy the request, then take a lazily
    // zeroed block (the C `malloc` returns NULL instead of aborting).
    let mut probe: Vec<u8> = Vec::new();
    probe.try_reserve_exact(n).ok()?;
    drop(probe);
    Some(vec![0u8; n])
}
