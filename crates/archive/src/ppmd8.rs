//! PPMd var.I rev.1 codec (used by the ZIP "PPMd" method 98).
//!
//! C: libarchive/archive_ppmd8.c, archive_ppmd8_private.h.
//! Based on 7-Zip's Ppmd8.c / Ppmd8Dec.c (Igor Pavlov, public domain),
//! PPMd var.I (Dmitry Shkarin, public domain) and the carry-less range
//! coder of Dmitry Subbotin.  libarchive only decodes (it has no PPMd8
//! encoder), and builds without `PPMD8_FREEZE_SUPPORT`, so the FREEZE
//! restore method does not exist (any non-zero restore method is CUT_OFF).
//!
//! The model lives in one byte arena like the C (see `ppmd7.rs` for the
//! mechanism).  Layouts, little-endian and packed:
//!
//! * context (12 bytes): `NumStats:u8 @0` (symbols minus one), `Flags:u8 @1`,
//!   `SummFreq:u16 @2`, `Stats:u32 @4`, `Suffix:u32 @8`; a one-state context
//!   keeps its state inline at offset 2;
//! * state (6 bytes): `Symbol:u8`, `Freq:u8`, `SuccessorLow:u16`,
//!   `SuccessorHigh:u16`;
//! * free node (12 bytes): `Stamp:u32 @0` (0xFFFFFFFF = free), `Next:u32 @4`,
//!   `NU:u32 @8`.
//!
//! DEVIATIONS (only where the C divides by zero or spins forever on corrupt
//! input): the decoder returns -2 instead of dividing by a collapsed range
//! and leaves the renormalisation loop instead of spinning on a zero range.

#![allow(clippy::needless_range_loop)] // index loops mirror the C loops

use crate::ppmd_util::{
    alloc_zeroed_vec, ppmd_update_prob_0, ppmd_update_prob_1, Arena, ByteIn, PpmdSee,
    PPMD_BIN_SCALE, PPMD_NUM_INDEXES, PPMD_PERIOD_BITS, STATE_SIZE, UNIT_SIZE,
};

pub const PPMD8_MIN_ORDER: u32 = 2;
pub const PPMD8_MAX_ORDER: u32 = 16;

pub const PPMD8_RESTORE_METHOD_RESTART: u32 = 0;
pub const PPMD8_RESTORE_METHOD_CUT_OFF: u32 = 1;

const MAX_FREQ: u32 = 124;
const K_TOP: u32 = 1 << 24;
const K_BOT: u32 = 1 << 15;
const EMPTY_NODE: u32 = 0xFFFF_FFFF;

static PPMD8_K_EXP_ESCAPE: [u32; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];
static K_INIT_BIN_ESC: [u32; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];

/// A SEE context handle (`Ppmd8_MakeEscFreq` result).
#[derive(Clone, Copy)]
enum SeeRef {
    Dummy,
    Idx(usize, usize),
}

/// A slot holding a node reference (`CPpmd8_Node_Ref *` in the C).
#[derive(Clone, Copy)]
enum Slot {
    Head,
    FreeList(usize),
    /// The `Next` field of the node at this offset.
    NodeNext(u32),
}

/// The PPMd8 model and range decoder (`CPpmd8`).
pub struct Ppmd8 {
    a: Arena,
    min_context: u32,
    max_context: u32,
    found_state: u32,
    order_fall: u32,
    init_esc: u32,
    prev_success: u32,
    max_order: u32,
    run_length: i32,
    init_rl: i32,

    size: u32,
    glue_count: u32,
    lo_unit: u32,
    hi_unit: u32,
    text: u32,
    units_start: u32,
    align_offset: u32,
    restore_method: u32,

    // Range coder.
    range: u32,
    code: u32,
    low: u32,

    indx2units: [u8; PPMD_NUM_INDEXES],
    units2indx: [u8; 128],
    free_list: [u32; PPMD_NUM_INDEXES],
    stamps: [u32; PPMD_NUM_INDEXES],

    ns2bsindx: [u8; 256],
    ns2indx: [u8; 260],
    dummy_see: PpmdSee,
    see: [[PpmdSee; 32]; 24],
    bin_summ: [[u16; 64]; 25],
}

impl Default for Ppmd8 {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn u2b(nu: u32) -> u32 {
    nu.wrapping_mul(UNIT_SIZE)
}

impl Ppmd8 {
    /// `Ppmd8_Construct`
    // C: libarchive/archive_ppmd8.c:60
    pub fn new() -> Ppmd8 {
        let mut p = Ppmd8 {
            a: Arena { mem: Vec::new() },
            min_context: 0,
            max_context: 0,
            found_state: 0,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order: 0,
            run_length: 0,
            init_rl: 0,
            size: 0,
            glue_count: 0,
            lo_unit: 0,
            hi_unit: 0,
            text: 0,
            units_start: 0,
            align_offset: 0,
            restore_method: 0,
            range: 0,
            code: 0,
            low: 0,
            indx2units: [0; PPMD_NUM_INDEXES],
            units2indx: [0; 128],
            free_list: [0; PPMD_NUM_INDEXES],
            stamps: [0; PPMD_NUM_INDEXES],
            ns2bsindx: [0; 256],
            ns2indx: [0; 260],
            dummy_see: PpmdSee::default(),
            see: [[PpmdSee::default(); 32]; 24],
            bin_summ: [[0; 64]; 25],
        };

        let mut k = 0usize;
        for i in 0..PPMD_NUM_INDEXES {
            let mut step = if i >= 12 { 4 } else { (i >> 2) + 1 };
            loop {
                p.units2indx[k] = i as u8;
                k += 1;
                step -= 1;
                if step == 0 {
                    break;
                }
            }
            p.indx2units[i] = k as u8;
        }

        p.ns2bsindx[0] = 0;
        p.ns2bsindx[1] = 1 << 1;
        for v in &mut p.ns2bsindx[2..11] {
            *v = 2 << 1;
        }
        for v in &mut p.ns2bsindx[11..256] {
            *v = 3 << 1;
        }

        for i in 0..5 {
            p.ns2indx[i] = i as u8;
        }
        let (mut m, mut k) = (5u32, 1u32);
        for i in 5..260 {
            p.ns2indx[i] = m as u8;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 4;
            }
        }
        p
    }

    /// `Ppmd8_WasAllocated`
    pub fn was_allocated(&self) -> bool {
        !self.a.mem.is_empty()
    }

    /// `Ppmd8_Free`
    // C: libarchive/archive_ppmd8.c:86
    pub fn free(&mut self) {
        self.a.mem = Vec::new();
        self.size = 0;
    }

    /// `Ppmd8_Alloc`.  Returns false if the memory is not available.
    // C: libarchive/archive_ppmd8.c:93
    pub fn alloc(&mut self, size: u32) -> bool {
        if self.a.mem.is_empty() || self.size != size {
            self.free();
            self.align_offset = 4 - (size & 3);
            let total = self.align_offset as usize + size as usize;
            match alloc_zeroed_vec(total) {
                Some(v) => self.a.mem = v,
                None => return false,
            }
            self.size = size;
        }
        true
    }

    // ---- arena field accessors ----

    #[inline]
    fn num_stats(&self, c: u32) -> u32 {
        self.a.r8(c)
    }
    #[inline]
    fn set_num_stats(&mut self, c: u32, v: u32) {
        self.a.w8(c, v)
    }
    #[inline]
    fn flags(&self, c: u32) -> u32 {
        self.a.r8(c + 1)
    }
    #[inline]
    fn set_flags(&mut self, c: u32, v: u32) {
        self.a.w8(c + 1, v)
    }
    #[inline]
    fn summ_freq(&self, c: u32) -> u32 {
        self.a.r16(c + 2)
    }
    #[inline]
    fn set_summ_freq(&mut self, c: u32, v: u32) {
        self.a.w16(c + 2, v)
    }
    #[inline]
    fn stats(&self, c: u32) -> u32 {
        self.a.r32(c + 4)
    }
    #[inline]
    fn set_stats(&mut self, c: u32, v: u32) {
        self.a.w32(c + 4, v)
    }
    #[inline]
    fn suffix(&self, c: u32) -> u32 {
        self.a.r32(c + 8)
    }
    #[inline]
    fn set_suffix(&mut self, c: u32, v: u32) {
        self.a.w32(c + 8, v)
    }
    #[inline]
    fn one_state(c: u32) -> u32 {
        c + 2
    }
    #[inline]
    fn sym(&self, s: u32) -> u32 {
        self.a.r8(s)
    }
    #[inline]
    fn freq(&self, s: u32) -> u32 {
        self.a.r8(s + 1)
    }
    #[inline]
    fn set_freq(&mut self, s: u32, v: u32) {
        self.a.w8(s + 1, v)
    }
    #[inline]
    fn successor(&self, s: u32) -> u32 {
        self.a.r16(s + 2) | (self.a.r16(s + 4) << 16)
    }
    #[inline]
    fn set_successor(&mut self, s: u32, v: u32) {
        self.a.w16(s + 2, v & 0xFFFF);
        self.a.w16(s + 4, (v >> 16) & 0xFFFF);
    }
    #[inline]
    fn copy_state(&mut self, dst: u32, src: u32) {
        self.a.copy(dst, src, STATE_SIZE);
    }
    fn swap_states(&mut self, t1: u32, t2: u32) {
        let mut tmp = [0u8; STATE_SIZE as usize];
        tmp.copy_from_slice(&self.a.mem[t1 as usize..(t1 + STATE_SIZE) as usize]);
        self.a.copy(t1, t2, STATE_SIZE);
        self.a.mem[t2 as usize..(t2 + STATE_SIZE) as usize].copy_from_slice(&tmp);
    }
    fn read_state(&self, s: u32) -> [u8; STATE_SIZE as usize] {
        let mut tmp = [0u8; STATE_SIZE as usize];
        tmp.copy_from_slice(&self.a.mem[s as usize..(s + STATE_SIZE) as usize]);
        tmp
    }
    fn write_state(&mut self, s: u32, v: &[u8; STATE_SIZE as usize]) {
        self.a.mem[s as usize..(s + STATE_SIZE) as usize].copy_from_slice(v);
    }
    #[inline]
    fn u2i(&self, nu: u32) -> usize {
        usize::from(self.units2indx[nu as usize - 1])
    }
    #[inline]
    fn i2u(&self, indx: usize) -> u32 {
        u32::from(self.indx2units[indx])
    }

    // ---- node (free block) fields ----
    #[inline]
    fn node_stamp(&self, n: u32) -> u32 {
        self.a.r32(n)
    }
    #[inline]
    fn node_next(&self, n: u32) -> u32 {
        self.a.r32(n + 4)
    }
    #[inline]
    fn node_nu(&self, n: u32) -> u32 {
        self.a.r32(n + 8)
    }

    // ---- memory allocator ----

    // C: libarchive/archive_ppmd8.c:113 (InsertNode)
    fn insert_node(&mut self, node: u32, indx: usize) {
        self.a.w32(node, EMPTY_NODE);
        self.a.w32(node + 4, self.free_list[indx]);
        let nu = self.i2u(indx);
        self.a.w32(node + 8, nu);
        self.free_list[indx] = node;
        self.stamps[indx] = self.stamps[indx].wrapping_add(1);
    }

    // C: libarchive/archive_ppmd8.c:122 (RemoveNode)
    fn remove_node(&mut self, indx: usize) -> u32 {
        let node = self.free_list[indx];
        self.free_list[indx] = self.node_next(node);
        self.stamps[indx] = self.stamps[indx].wrapping_sub(1);
        node
    }

    // C: libarchive/archive_ppmd8.c:130 (SplitBlock)
    fn split_block(&mut self, ptr: u32, old_indx: usize, new_indx: usize) {
        let nu = self.i2u(old_indx) - self.i2u(new_indx);
        let ptr = ptr + u2b(self.i2u(new_indx));
        let mut i = self.u2i(nu);
        if self.i2u(i) != nu {
            i -= 1;
            let k = self.i2u(i);
            self.insert_node(ptr + u2b(k), (nu - k - 1) as usize);
        }
        self.insert_node(ptr, i);
    }

    fn slot_set(&mut self, head: &mut u32, slot: Slot, v: u32) {
        match slot {
            Slot::Head => *head = v,
            Slot::FreeList(i) => self.free_list[i] = v,
            Slot::NodeNext(n) => self.a.w32(n + 4, v),
        }
    }

    fn slot_get(&self, head: u32, slot: Slot) -> u32 {
        match slot {
            Slot::Head => head,
            Slot::FreeList(i) => self.free_list[i],
            Slot::NodeNext(n) => self.node_next(n),
        }
    }

    // C: libarchive/archive_ppmd8.c:142 (GlueFreeBlocks)
    fn glue_free_blocks(&mut self) {
        let mut head = 0u32;
        let mut prev = Slot::Head;

        self.glue_count = 1 << 13;
        self.stamps = [0; PPMD_NUM_INDEXES];

        // Order-0 context is always at top UNIT, so we don't need guard NODE
        // at the end.  All blocks up to LoUnit can be free, so we need guard
        // NODE at LoUnit.
        if self.lo_unit != self.hi_unit {
            self.a.w32(self.lo_unit, 0);
        }

        // Glue free blocks.
        for i in 0..PPMD_NUM_INDEXES {
            let mut next = self.free_list[i];
            self.free_list[i] = 0;
            while next != 0 {
                let node = next;
                if self.node_nu(node) != 0 {
                    self.slot_set(&mut head, prev, next);
                    prev = Slot::NodeNext(node);
                    loop {
                        let node2 = node.wrapping_add(self.node_nu(node).wrapping_mul(UNIT_SIZE));
                        if self.node_stamp(node2) != EMPTY_NODE {
                            break;
                        }
                        let nu = self.node_nu(node).wrapping_add(self.node_nu(node2));
                        self.a.w32(node + 8, nu);
                        self.a.w32(node2 + 8, 0);
                    }
                }
                next = self.node_next(node);
            }
        }
        self.slot_set(&mut head, prev, 0);

        // Fill lists of free blocks.
        while head != 0 {
            let mut node = head;
            head = self.node_next(node);
            let mut nu = self.node_nu(node);
            if nu == 0 {
                continue;
            }
            while nu > 128 {
                self.insert_node(node, PPMD_NUM_INDEXES - 1);
                nu -= 128;
                node += 128 * UNIT_SIZE;
            }
            let mut i = self.u2i(nu);
            if self.i2u(i) != nu {
                i -= 1;
                let k = self.i2u(i);
                self.insert_node(node + k * UNIT_SIZE, (nu - k - 1) as usize);
            }
            self.insert_node(node, i);
        }
    }

    // C: libarchive/archive_ppmd8.c:204 (AllocUnitsRare); returns 0 for NULL
    fn alloc_units_rare(&mut self, indx: usize) -> u32 {
        if self.glue_count == 0 {
            self.glue_free_blocks();
            if self.free_list[indx] != 0 {
                return self.remove_node(indx);
            }
        }
        let mut i = indx;
        loop {
            i += 1;
            if i == PPMD_NUM_INDEXES {
                let num_bytes = u2b(self.i2u(indx));
                self.glue_count = self.glue_count.wrapping_sub(1);
                return if self.units_start.wrapping_sub(self.text) > num_bytes {
                    self.units_start -= num_bytes;
                    self.units_start
                } else {
                    0
                };
            }
            if self.free_list[i] != 0 {
                break;
            }
        }
        let ret = self.remove_node(i);
        self.split_block(ret, i, indx);
        ret
    }

    // C: libarchive/archive_ppmd8.c:230 (AllocUnits); returns 0 for NULL
    fn alloc_units(&mut self, indx: usize) -> u32 {
        if self.free_list[indx] != 0 {
            return self.remove_node(indx);
        }
        let num_bytes = u2b(self.i2u(indx));
        if num_bytes <= self.hi_unit.wrapping_sub(self.lo_unit) {
            let ret = self.lo_unit;
            self.lo_unit += num_bytes;
            return ret;
        }
        self.alloc_units_rare(indx)
    }

    // C: libarchive/archive_ppmd8.c:253 (ShrinkUnits)
    fn shrink_units(&mut self, old_ptr: u32, old_nu: u32, new_nu: u32) -> u32 {
        let i0 = self.u2i(old_nu);
        let i1 = self.u2i(new_nu);
        if i0 == i1 {
            return old_ptr;
        }
        if self.free_list[i1] != 0 {
            let ptr = self.remove_node(i1);
            self.a.copy(ptr, old_ptr, new_nu * UNIT_SIZE);
            self.insert_node(old_ptr, i0);
            return ptr;
        }
        self.split_block(old_ptr, i0, i1);
        old_ptr
    }

    // C: libarchive/archive_ppmd8.c:270 (FreeUnits)
    fn free_units(&mut self, ptr: u32, nu: u32) {
        let i = self.u2i(nu);
        self.insert_node(ptr, i);
    }

    // C: libarchive/archive_ppmd8.c:275 (SpecialFreeUnit)
    fn special_free_unit(&mut self, ptr: u32) {
        if ptr != self.units_start {
            self.insert_node(ptr, 0);
        } else {
            self.units_start += UNIT_SIZE;
        }
    }

    // C: libarchive/archive_ppmd8.c:288 (MoveUnitsUp); returns the new pointer
    fn move_units_up(&mut self, old_ptr: u32, nu: u32) -> u32 {
        let indx = self.u2i(nu);
        if old_ptr > self.units_start.wrapping_add(16 * 1024) || old_ptr > self.free_list[indx] {
            return old_ptr;
        }
        let ptr = self.remove_node(indx);
        self.a.copy(ptr, old_ptr, nu * UNIT_SIZE);
        if old_ptr != self.units_start {
            self.insert_node(old_ptr, indx);
        } else {
            self.units_start += u2b(self.i2u(indx));
        }
        ptr
    }

    // C: libarchive/archive_ppmd8.c:305 (ExpandTextArea)
    fn expand_text_area(&mut self) {
        let mut count = [0u32; PPMD_NUM_INDEXES];
        if self.lo_unit != self.hi_unit {
            self.a.w32(self.lo_unit, 0);
        }

        {
            let mut node = self.units_start;
            while self.node_stamp(node) == EMPTY_NODE {
                self.a.w32(node, 0);
                let idx = self.u2i(self.node_nu(node));
                count[idx] += 1;
                node = node.wrapping_add(self.node_nu(node).wrapping_mul(UNIT_SIZE));
            }
            self.units_start = node;
        }

        let mut dummy_head = 0u32;
        for i in 0..PPMD_NUM_INDEXES {
            let mut next = Slot::FreeList(i);
            while count[i] != 0 {
                let mut node = self.slot_get(dummy_head, next);
                while self.node_stamp(node) == 0 {
                    let nn = self.node_next(node);
                    self.slot_set(&mut dummy_head, next, nn);
                    node = nn;
                    self.stamps[i] = self.stamps[i].wrapping_sub(1);
                    count[i] -= 1;
                    if count[i] == 0 {
                        break;
                    }
                }
                next = Slot::NodeNext(node);
            }
        }
    }

    // C: libarchive/archive_ppmd8.c:360 (RestartModel)
    fn restart_model(&mut self) {
        self.free_list = [0; PPMD_NUM_INDEXES];
        self.stamps = [0; PPMD_NUM_INDEXES];
        self.text = self.align_offset; // RESET_TEXT(0)
        self.hi_unit = self.text + self.size;
        self.units_start = self.hi_unit - self.size / 8 / UNIT_SIZE * 7 * UNIT_SIZE;
        self.lo_unit = self.units_start;
        self.glue_count = 0;

        self.order_fall = self.max_order;
        self.init_rl = -(self.max_order.min(12) as i32) - 1;
        self.run_length = self.init_rl;
        self.prev_success = 0;

        self.hi_unit -= UNIT_SIZE; // AllocContext(p)
        self.min_context = self.hi_unit;
        self.max_context = self.hi_unit;
        let mc = self.min_context;
        self.set_suffix(mc, 0);
        self.set_num_stats(mc, 255);
        self.set_flags(mc, 0);
        self.set_summ_freq(mc, 256 + 1);
        self.found_state = self.lo_unit; // AllocUnits(p, PPMD_NUM_INDEXES - 1)
        self.lo_unit += u2b(256 / 2);
        let fs = self.found_state;
        self.set_stats(mc, fs);
        for i in 0..256u32 {
            let s = fs + i * STATE_SIZE;
            self.a.w8(s, i);
            self.a.w8(s + 1, 1);
            self.set_successor(s, 0);
        }

        let mut i = 0usize;
        for m in 0..25usize {
            while usize::from(self.ns2indx[i]) == m {
                i += 1;
            }
            for k in 0..8usize {
                let val = (PPMD_BIN_SCALE - K_INIT_BIN_ESC[k] / (i as u32 + 1)) as u16;
                let mut r = 0;
                while r < 64 {
                    self.bin_summ[m][k + r] = val;
                    r += 8;
                }
            }
        }

        let mut i = 0usize;
        for m in 0..24usize {
            while usize::from(self.ns2indx[i + 3]) == m + 3 {
                i += 1;
            }
            for k in 0..32usize {
                let s = &mut self.see[m][k];
                s.shift = (PPMD_PERIOD_BITS - 4) as u8;
                s.summ = ((2 * i as u32 + 5) << s.shift) as u16;
                s.count = 7;
            }
        }
    }

    /// `Ppmd8_Init`
    // C: libarchive/archive_ppmd8.c:416
    pub fn init(&mut self, max_order: u32, restore_method: u32) {
        self.max_order = max_order;
        self.restore_method = restore_method;
        self.restart_model();
        self.dummy_see.shift = PPMD_PERIOD_BITS as u8;
        self.dummy_see.summ = 0; // unused
        self.dummy_see.count = 64; // unused
    }

    // C: libarchive/archive_ppmd8.c:426 (Refresh)
    fn refresh(&mut self, ctx: u32, old_nu: u32, scale: u32) {
        let mut i = self.num_stats(ctx);
        let st = self.stats(ctx);
        let mut s = self.shrink_units(st, old_nu, (i + 2) >> 1);
        self.set_stats(ctx, s);
        let mut flags =
            (self.flags(ctx) & (0x10 + 0x04 * scale)) + 0x08 * u32::from(self.sym(s) >= 0x40);
        let mut esc_freq = self.summ_freq(ctx).wrapping_sub(self.freq(s));
        let nf = (self.freq(s) + scale) >> scale;
        self.set_freq(s, nf);
        let mut sum_freq = nf;
        loop {
            s += STATE_SIZE;
            esc_freq = esc_freq.wrapping_sub(self.freq(s));
            let nf = (self.freq(s) + scale) >> scale;
            self.set_freq(s, nf);
            sum_freq += nf;
            flags |= 0x08 * u32::from(self.sym(s) >= 0x40);
            i -= 1;
            if i == 0 {
                break;
            }
        }
        self.set_summ_freq(
            ctx,
            sum_freq.wrapping_add(esc_freq.wrapping_add(scale) >> scale),
        );
        self.set_flags(ctx, flags);
    }

    // C: libarchive/archive_ppmd8.c:458 (CutOff); returns the context ref or 0
    fn cut_off(&mut self, ctx: u32, order: u32) -> u32 {
        if self.num_stats(ctx) == 0 {
            let s = Self::one_state(ctx);
            if self.successor(s) >= self.units_start {
                if order < self.max_order {
                    let c = self.successor(s);
                    let r = self.cut_off(c, order + 1);
                    self.set_successor(s, r);
                } else {
                    self.set_successor(s, 0);
                }
                if self.successor(s) != 0 || order <= 9 {
                    // O_BOUND
                    return ctx;
                }
            }
            self.special_free_unit(ctx);
            return 0;
        }

        let tmp = (self.num_stats(ctx) + 2) >> 1;
        let st = self.stats(ctx);
        let moved = self.move_units_up(st, tmp);
        self.set_stats(ctx, moved);

        let mut i = self.num_stats(ctx) as i32;
        let mut s = self.stats(ctx) + (i as u32) * STATE_SIZE;
        while s >= self.stats(ctx) {
            if self.successor(s) < self.units_start {
                let s2 = self.stats(ctx) + (i as u32).wrapping_mul(STATE_SIZE);
                i -= 1;
                self.set_successor(s, 0);
                self.swap_states(s, s2);
            } else if order < self.max_order {
                let c = self.successor(s);
                let r = self.cut_off(c, order + 1);
                self.set_successor(s, r);
            } else {
                self.set_successor(s, 0);
            }
            s = s.wrapping_sub(STATE_SIZE);
        }

        if i != self.num_stats(ctx) as i32 && order != 0 {
            self.set_num_stats(ctx, i as u32 & 0xFF);
            let s = self.stats(ctx);
            if i < 0 {
                self.free_units(s, tmp);
                self.special_free_unit(ctx);
                return 0;
            }
            if i == 0 {
                let f = (self.flags(ctx) & 0x10) + 0x08 * u32::from(self.sym(s) >= 0x40);
                self.set_flags(ctx, f);
                self.copy_state(Self::one_state(ctx), s);
                self.free_units(s, tmp);
                // 9.31: the code was fixed.  It's was not BUG, if Freq <= MAX_FREQ = 124
                let os = Self::one_state(ctx);
                let nf = (self.freq(os) + 11) >> 3;
                self.set_freq(os, nf);
            } else {
                let scale = u32::from(self.summ_freq(ctx) > 16 * i as u32);
                self.refresh(ctx, tmp, scale);
            }
        }
        ctx
    }

    // C: libarchive/archive_ppmd8.c:559 (GetUsedMemory)
    fn get_used_memory(&self) -> u32 {
        let mut v = 0u32;
        for i in 0..PPMD_NUM_INDEXES {
            v = v.wrapping_add(self.stamps[i].wrapping_mul(self.i2u(i)));
        }
        self.size
            .wrapping_sub(self.hi_unit.wrapping_sub(self.lo_unit))
            .wrapping_sub(self.units_start.wrapping_sub(self.text))
            .wrapping_sub(u2b(v))
    }

    // C: libarchive/archive_ppmd8.c:578 (RestoreModel)
    fn restore_model(&mut self, c1: u32) {
        self.text = self.align_offset; // RESET_TEXT(0)
        let mut c = self.max_context;
        while c != c1 {
            let ns = self.num_stats(c).wrapping_sub(1) & 0xFF;
            self.set_num_stats(c, ns);
            if ns == 0 {
                let s = self.stats(c);
                let f = (self.flags(c) & 0x10) + 0x08 * u32::from(self.sym(s) >= 0x40);
                self.set_flags(c, f);
                self.copy_state(Self::one_state(c), s);
                self.special_free_unit(s);
                let os = Self::one_state(c);
                let nf = (self.freq(os) + 11) >> 3;
                self.set_freq(os, nf);
            } else {
                self.refresh(c, (ns + 3) >> 1, 0);
            }
            c = self.suffix(c);
        }

        while c != self.min_context {
            if self.num_stats(c) == 0 {
                let os = Self::one_state(c);
                let f = self.freq(os);
                self.set_freq(os, f - (f >> 1));
            } else {
                let sf = (self.summ_freq(c) + 4) & 0xFFFF;
                self.set_summ_freq(c, sf);
                if sf > 128 + 4 * self.num_stats(c) {
                    self.refresh(c, (self.num_stats(c) + 2) >> 1, 1);
                }
            }
            c = self.suffix(c);
        }

        if self.restore_method == PPMD8_RESTORE_METHOD_RESTART
            || self.get_used_memory() < (self.size >> 1)
        {
            self.restart_model();
        } else {
            while self.suffix(self.max_context) != 0 {
                self.max_context = self.suffix(self.max_context);
            }
            loop {
                let mc = self.max_context;
                self.cut_off(mc, 0);
                self.expand_text_area();
                if self.get_used_memory() <= 3 * (self.size >> 2) {
                    break;
                }
            }
            self.glue_count = 0;
            self.order_fall = self.max_order;
        }
    }

    // C: libarchive/archive_ppmd8.c:636 (CreateSuccessors); returns 0 for NULL
    fn create_successors(&mut self, skip: bool, mut s1: u32, mut c: u32) -> u32 {
        let up_branch = self.successor(self.found_state);
        let mut ps = [0u32; PPMD8_MAX_ORDER as usize + 1];
        let mut num_ps = 0usize;
        let found_sym = self.sym(self.found_state);

        if !skip {
            ps[num_ps] = self.found_state;
            num_ps += 1;
        }

        while self.suffix(c) != 0 {
            c = self.suffix(c);
            let s;
            if s1 != 0 {
                s = s1;
                s1 = 0;
            } else if self.num_stats(c) != 0 {
                let mut t = self.stats(c);
                while self.sym(t) != found_sym {
                    t += STATE_SIZE;
                }
                s = t;
                if self.freq(s) < MAX_FREQ - 9 {
                    let f = self.freq(s) + 1;
                    self.set_freq(s, f);
                    let sf = self.summ_freq(c) + 1;
                    self.set_summ_freq(c, sf);
                }
            } else {
                s = Self::one_state(c);
                let sfx_ns = self.num_stats(self.suffix(c));
                let f = self.freq(s);
                self.set_freq(s, f + (u32::from(sfx_ns == 0) & u32::from(f < 24)));
            }
            let successor = self.successor(s);
            if successor != up_branch {
                c = successor;
                if num_ps == 0 {
                    return c;
                }
                break;
            }
            ps[num_ps] = s;
            num_ps += 1;
        }

        let up_symbol = self.a.r8(up_branch);
        let up_successor = up_branch + 1;
        let flags = 0x10 * u32::from(found_sym >= 0x40) + 0x08 * u32::from(up_symbol >= 0x40);

        let up_freq = if self.num_stats(c) == 0 {
            self.freq(Self::one_state(c))
        } else {
            let mut s = self.stats(c);
            while self.sym(s) != up_symbol {
                s += STATE_SIZE;
            }
            let cf = self.freq(s).wrapping_sub(1);
            let s0 = self
                .summ_freq(c)
                .wrapping_sub(self.num_stats(c))
                .wrapping_sub(cf);
            (1 + if 2 * cf <= s0 {
                u32::from(5 * cf > s0)
            } else {
                // The C divides unconditionally.
                cf.wrapping_add(2 * s0)
                    .wrapping_sub(3)
                    .checked_div(s0)
                    .unwrap_or(0)
            }) & 0xFF
        };

        while num_ps != 0 {
            // Create child: AllocContext(p)
            let c1;
            if self.hi_unit != self.lo_unit {
                self.hi_unit -= UNIT_SIZE;
                c1 = self.hi_unit;
            } else if self.free_list[0] != 0 {
                c1 = self.remove_node(0);
            } else {
                c1 = self.alloc_units_rare(0);
                if c1 == 0 {
                    return 0;
                }
            }
            self.set_num_stats(c1, 0);
            self.set_flags(c1, flags);
            let os = Self::one_state(c1);
            self.a.w8(os, up_symbol);
            self.a.w8(os + 1, up_freq);
            self.set_successor(os, up_successor);
            self.set_suffix(c1, c);
            num_ps -= 1;
            self.set_successor(ps[num_ps], c1);
            c = c1;
        }

        c
    }

    // C: libarchive/archive_ppmd8.c:723 (ReduceOrder); returns 0 for NULL
    fn reduce_order(&mut self, mut s1: u32, mut c: u32) -> u32 {
        let mut s;
        let c1 = c;
        let up_branch = self.text;
        let found_sym = self.sym(self.found_state);

        let fs = self.found_state;
        self.set_successor(fs, up_branch);
        self.order_fall += 1;

        loop {
            if s1 != 0 {
                c = self.suffix(c);
                s = s1;
                s1 = 0;
            } else {
                if self.suffix(c) == 0 {
                    return c;
                }
                c = self.suffix(c);
                if self.num_stats(c) != 0 {
                    s = self.stats(c);
                    if self.sym(s) != found_sym {
                        loop {
                            s += STATE_SIZE;
                            if self.sym(s) == found_sym {
                                break;
                            }
                        }
                    }
                    if self.freq(s) < MAX_FREQ - 9 {
                        let f = self.freq(s) + 2;
                        self.set_freq(s, f);
                        let sf = self.summ_freq(c) + 2;
                        self.set_summ_freq(c, sf);
                    }
                } else {
                    s = Self::one_state(c);
                    let f = self.freq(s);
                    self.set_freq(s, f + u32::from(f < 32));
                }
            }
            if self.successor(s) != 0 {
                break;
            }
            self.set_successor(s, up_branch);
            self.order_fall += 1;
        }

        if self.successor(s) <= up_branch {
            let s2 = self.found_state;
            self.found_state = s;

            let successor = self.create_successors(false, 0, c);
            if successor == 0 {
                self.set_successor(s, 0);
            } else {
                self.set_successor(s, successor);
            }
            self.found_state = s2;
        }

        if self.order_fall == 1 && c1 == self.max_context {
            let sv = self.successor(s);
            let fs = self.found_state;
            self.set_successor(fs, sv);
            self.text -= 1;
        }
        let sv = self.successor(s);
        if sv == 0 {
            return 0;
        }
        sv
    }

    // C: libarchive/archive_ppmd8.c:808 (UpdateModel)
    fn update_model(&mut self) {
        let mut f_successor = self.successor(self.found_state);
        let f_freq = self.freq(self.found_state);
        let f_symbol = self.sym(self.found_state);
        let mut s = 0u32;

        if f_freq < MAX_FREQ / 4 && self.suffix(self.min_context) != 0 {
            let c = self.suffix(self.min_context);

            if self.num_stats(c) == 0 {
                s = Self::one_state(c);
                if self.freq(s) < 32 {
                    let f = self.freq(s) + 1;
                    self.set_freq(s, f);
                }
            } else {
                s = self.stats(c);
                if self.sym(s) != f_symbol {
                    loop {
                        s += STATE_SIZE;
                        if self.sym(s) == f_symbol {
                            break;
                        }
                    }
                    if self.freq(s) >= self.freq(s - STATE_SIZE) {
                        self.swap_states(s, s - STATE_SIZE);
                        s -= STATE_SIZE;
                    }
                }
                if self.freq(s) < MAX_FREQ - 9 {
                    let f = self.freq(s) + 2;
                    self.set_freq(s, f);
                    let sf = self.summ_freq(c) + 2;
                    self.set_summ_freq(c, sf);
                }
            }
        }

        let mut c = self.max_context;
        if self.order_fall == 0 && f_successor != 0 {
            let cs = self.create_successors(true, s, self.min_context);
            if cs == 0 {
                let fs = self.found_state;
                self.set_successor(fs, 0);
                self.restore_model(c);
            } else {
                let fs = self.found_state;
                self.set_successor(fs, cs);
                self.max_context = cs;
            }
            return;
        }

        let sym = self.sym(self.found_state);
        self.a.w8(self.text, sym);
        self.text += 1;
        let mut successor = self.text;
        if self.text >= self.units_start {
            self.restore_model(c); // check it
            return;
        }

        if f_successor == 0 {
            let cs = self.reduce_order(s, self.min_context);
            if cs == 0 {
                self.restore_model(c);
                return;
            }
            f_successor = cs;
        } else if f_successor < self.units_start {
            let cs = self.create_successors(false, s, self.min_context);
            if cs == 0 {
                self.restore_model(c);
                return;
            }
            f_successor = cs;
        }

        self.order_fall -= 1;
        if self.order_fall == 0 {
            successor = f_successor;
            if self.max_context != self.min_context {
                self.text -= 1;
            }
        }

        let ns = self.num_stats(self.min_context);
        let s0 = self
            .summ_freq(self.min_context)
            .wrapping_sub(ns)
            .wrapping_sub(f_freq);
        let flag = 0x08 * u32::from(f_symbol >= 0x40);

        while c != self.min_context {
            let ns1 = self.num_stats(c);
            if ns1 != 0 {
                if ns1 & 1 != 0 {
                    // Expand for one UNIT.
                    let old_nu = (ns1 + 1) >> 1;
                    let i = self.u2i(old_nu);
                    if i != self.u2i(old_nu + 1) {
                        let ptr = self.alloc_units(i + 1);
                        if ptr == 0 {
                            self.restore_model(c);
                            return;
                        }
                        let old_ptr = self.stats(c);
                        self.a.copy(ptr, old_ptr, old_nu * UNIT_SIZE);
                        self.insert_node(old_ptr, i);
                        self.set_stats(c, ptr);
                    }
                }
                let sf = self.summ_freq(c);
                self.set_summ_freq(c, sf + u32::from(3 * ns1 + 1 < ns));
            } else {
                let s2 = self.alloc_units(0);
                if s2 == 0 {
                    self.restore_model(c);
                    return;
                }
                self.copy_state(s2, Self::one_state(c));
                self.set_stats(c, s2);
                let f = self.freq(s2);
                let nf = if f < MAX_FREQ / 4 - 1 {
                    f << 1
                } else {
                    MAX_FREQ - 4
                };
                self.set_freq(s2, nf);
                self.set_summ_freq(c, nf + self.init_esc + u32::from(ns > 2));
            }
            let sfc = self.summ_freq(c);
            let mut cf = 2u32.wrapping_mul(f_freq).wrapping_mul(sfc + 6);
            let sf = s0.wrapping_add(sfc);
            if cf < 6u32.wrapping_mul(sf) {
                cf = 1 + u32::from(cf > sf) + u32::from(cf >= 4u32.wrapping_mul(sf));
                self.set_summ_freq(c, sfc + 4);
            } else {
                cf = 4
                    + u32::from(cf > 9u32.wrapping_mul(sf))
                    + u32::from(cf > 12u32.wrapping_mul(sf))
                    + u32::from(cf > 15u32.wrapping_mul(sf));
                self.set_summ_freq(c, sfc + cf);
            }
            {
                let s2 = self.stats(c) + (ns1 + 1) * STATE_SIZE;
                self.set_successor(s2, successor);
                self.a.w8(s2, f_symbol);
                self.a.w8(s2 + 1, cf);
                let f = self.flags(c) | flag;
                self.set_flags(c, f);
                self.set_num_stats(c, ns1 + 1);
            }
            c = self.suffix(c);
        }
        self.max_context = f_successor;
        self.min_context = f_successor;
    }

    // C: libarchive/archive_ppmd8.c:1007 (Rescale)
    fn rescale(&mut self) {
        let mc = self.min_context;
        let stats = self.stats(mc);
        let mut s = self.found_state;

        // Move the found state to the front.
        {
            let tmp = self.read_state(s);
            while s != stats {
                self.copy_state(s, s - STATE_SIZE);
                s -= STATE_SIZE;
            }
            self.write_state(s, &tmp);
        }
        let mut esc_freq = self.summ_freq(mc).wrapping_sub(self.freq(s));
        let adder = u32::from(self.order_fall != 0);
        let nf = (self.freq(s) + 4) & 0xFF;
        self.set_freq(s, (nf + adder) >> 1);
        let mut sum_freq = self.freq(s);

        let mut i = self.num_stats(mc);
        loop {
            s += STATE_SIZE;
            esc_freq = esc_freq.wrapping_sub(self.freq(s));
            let nf = (self.freq(s) + adder) >> 1;
            self.set_freq(s, nf);
            sum_freq += nf;
            if self.freq(s) > self.freq(s - STATE_SIZE) {
                let mut s1 = s;
                let tmp = self.read_state(s1);
                let tmp_freq = u32::from(tmp[1]);
                loop {
                    self.copy_state(s1, s1 - STATE_SIZE);
                    s1 -= STATE_SIZE;
                    if s1 == stats || tmp_freq <= self.freq(s1 - STATE_SIZE) {
                        break;
                    }
                }
                self.write_state(s1, &tmp);
            }
            i -= 1;
            if i == 0 {
                break;
            }
        }

        if self.freq(s) == 0 {
            let num_stats = self.num_stats(mc);
            loop {
                i += 1;
                s -= STATE_SIZE;
                if self.freq(s) != 0 {
                    break;
                }
            }
            esc_freq = esc_freq.wrapping_add(i);
            self.set_num_stats(mc, num_stats.wrapping_sub(i) & 0xFF);
            if self.num_stats(mc) == 0 {
                let mut tmp = self.read_state(stats);
                // The C divides unconditionally (escFreq is never 0 in a consistent model).
                let mut tf = (2 * u32::from(tmp[1]) + esc_freq.wrapping_sub(1))
                    .checked_div(esc_freq)
                    .unwrap_or(0)
                    & 0xFF;
                if tf > MAX_FREQ / 3 {
                    tf = MAX_FREQ / 3;
                }
                tmp[1] = tf as u8;
                let idx = self.u2i((num_stats + 2) >> 1);
                self.insert_node(stats, idx);
                let f = (self.flags(mc) & 0x10) + 0x08 * u32::from(tmp[0] >= 0x40);
                self.set_flags(mc, f);
                let os = Self::one_state(mc);
                self.found_state = os;
                self.write_state(os, &tmp);
                return;
            }
            let n0 = (num_stats + 2) >> 1;
            let n1 = (self.num_stats(mc) + 2) >> 1;
            if n0 != n1 {
                let ns = self.shrink_units(stats, n0, n1);
                self.set_stats(mc, ns);
            }
            let mut fl = self.flags(mc) & !0x08;
            let mut s = self.stats(mc);
            fl |= 0x08 * u32::from(self.sym(s) >= 0x40);
            let mut i = self.num_stats(mc);
            loop {
                s += STATE_SIZE;
                fl |= 0x08 * u32::from(self.sym(s) >= 0x40);
                i -= 1;
                if i == 0 {
                    break;
                }
            }
            self.set_flags(mc, fl);
        }
        self.set_summ_freq(
            mc,
            sum_freq.wrapping_add(esc_freq).wrapping_sub(esc_freq >> 1),
        );
        let f = self.flags(mc) | 0x4;
        self.set_flags(mc, f);
        self.found_state = self.stats(mc);
    }

    // C: libarchive/archive_ppmd8.c:1105 (Ppmd8_MakeEscFreq)
    fn make_esc_freq(&mut self, num_masked1: u32) -> (SeeRef, u32) {
        let mc = self.min_context;
        let ns = self.num_stats(mc);
        if ns != 0xFF {
            let row = usize::from(self.ns2indx[ns as usize + 2]) - 3;
            let sfx_ns = self.num_stats(self.suffix(mc));
            let col = u32::from(self.summ_freq(mc) > 11 * (ns + 1))
                + 2 * u32::from(2 * ns < sfx_ns + num_masked1)
                + self.flags(mc);
            let col = col as usize;
            let see = &mut self.see[row][col];
            let r = u32::from(see.summ) >> see.shift;
            see.summ = see.summ.wrapping_sub(r as u16);
            (SeeRef::Idx(row, col), r + u32::from(r == 0))
        } else {
            (SeeRef::Dummy, 1)
        }
    }

    fn see_mut(&mut self, r: SeeRef) -> &mut PpmdSee {
        match r {
            SeeRef::Dummy => &mut self.dummy_see,
            SeeRef::Idx(a, b) => &mut self.see[a][b],
        }
    }

    // C: libarchive/archive_ppmd8.c:1131 (NextContext)
    fn next_context(&mut self) {
        let c = self.successor(self.found_state);
        if self.order_fall == 0 && c >= self.units_start {
            self.min_context = c;
            self.max_context = c;
        } else {
            self.update_model();
            self.min_context = self.max_context;
        }
    }

    // C: libarchive/archive_ppmd8.c:1142 (Ppmd8_Update1)
    fn update1(&mut self) {
        let mut s = self.found_state;
        let f = (self.freq(s) + 4) & 0xFF;
        self.set_freq(s, f);
        let mc = self.min_context;
        let sf = self.summ_freq(mc) + 4;
        self.set_summ_freq(mc, sf);
        if self.freq(s) > self.freq(s - STATE_SIZE) {
            self.swap_states(s, s - STATE_SIZE);
            s -= STATE_SIZE;
            self.found_state = s;
            if self.freq(s) > MAX_FREQ {
                self.rescale();
            }
        }
        self.next_context();
    }

    // C: libarchive/archive_ppmd8.c:1156 (Ppmd8_Update1_0)
    fn update1_0(&mut self) {
        let fs = self.found_state;
        let mc = self.min_context;
        self.prev_success = u32::from(2 * self.freq(fs) >= self.summ_freq(mc));
        self.run_length = self.run_length.wrapping_add(self.prev_success as i32);
        let sf = self.summ_freq(mc) + 4;
        self.set_summ_freq(mc, sf);
        let f = (self.freq(fs) + 4) & 0xFF;
        self.set_freq(fs, f);
        if f > MAX_FREQ {
            self.rescale();
        }
        self.next_context();
    }

    // C: libarchive/archive_ppmd8.c:1165 (Ppmd8_UpdateBin)
    fn update_bin(&mut self) {
        let fs = self.found_state;
        let f = self.freq(fs);
        self.set_freq(fs, f + u32::from(f < 196));
        self.prev_success = 1;
        self.run_length = self.run_length.wrapping_add(1);
        self.next_context();
    }

    // C: libarchive/archive_ppmd8.c:1173 (Ppmd8_Update2)
    fn update2(&mut self) {
        let mc = self.min_context;
        let sf = self.summ_freq(mc) + 4;
        self.set_summ_freq(mc, sf);
        let fs = self.found_state;
        let f = (self.freq(fs) + 4) & 0xFF;
        self.set_freq(fs, f);
        if f > MAX_FREQ {
            self.rescale();
        }
        self.run_length = self.init_rl;
        self.update_model();
        self.min_context = self.max_context;
    }

    // ---- range decoder (Ppmd8Dec.c) ----

    /// `Ppmd8_RangeDec_Init`: false means a bad stream header.
    // C: libarchive/archive_ppmd8.c:1191
    pub fn range_dec_init<R: ByteIn>(&mut self, inp: &mut R) -> bool {
        self.low = 0;
        self.range = 0xFFFF_FFFF;
        self.code = 0;
        for _ in 0..4 {
            self.code = (self.code << 8) | u32::from(inp.read_byte());
        }
        self.code < 0xFFFF_FFFF
    }

    /// `Ppmd8_RangeDec_IsFinishedOK`
    pub fn is_finished_ok(&self) -> bool {
        self.code == 0
    }

    /// `RangeDec_GetThreshold` (u32::MAX flags a collapsed range).
    // C: libarchive/archive_ppmd8.c:1204
    fn get_threshold(&mut self, total: u32) -> u32 {
        self.range /= total;
        if self.range == 0 {
            // DEVIATION: the C divides by zero here (corrupt data).
            return u32::MAX;
        }
        self.code / self.range
    }

    // C: libarchive/archive_ppmd8.c:1209 (RangeDec_Decode)
    fn range_decode<R: ByteIn>(&mut self, inp: &mut R, start: u32, size: u32) {
        let start = start.wrapping_mul(self.range);
        self.low = self.low.wrapping_add(start);
        self.code = self.code.wrapping_sub(start);
        self.range = self.range.wrapping_mul(size);

        loop {
            let c1 = (self.low ^ self.low.wrapping_add(self.range)) < K_TOP;
            let cont = c1
                || (self.range < K_BOT && {
                    self.range = 0u32.wrapping_sub(self.low) & (K_BOT - 1);
                    true
                });
            if !cont {
                break;
            }
            if self.range == 0 && self.low == 0 {
                // DEVIATION: the C spins forever here (corrupt data).
                break;
            }
            self.code = (self.code << 8) | u32::from(inp.read_byte());
            self.range <<= 8;
            self.low <<= 8;
        }
    }

    /// `Ppmd8_DecodeSymbol`: the byte, -1 for the end mark, -2 for a data
    /// error.
    // C: libarchive/archive_ppmd8.c:1228 (Ppmd8_DecodeSymbol)
    pub fn decode_symbol<R: ByteIn>(&mut self, inp: &mut R) -> i32 {
        let mut char_mask = [0xFFu8; 256];
        let mc = self.min_context;
        if self.num_stats(mc) != 0 {
            let mut s = self.stats(mc);
            let summ = self.summ_freq(mc);
            let count = self.get_threshold(summ);
            let mut hi_cnt = self.freq(s);
            if count < hi_cnt {
                self.range_decode(inp, 0, self.freq(s));
                self.found_state = s;
                let symbol = self.sym(s);
                self.update1_0();
                return symbol as i32;
            }
            self.prev_success = 0;
            let mut i = self.num_stats(mc);
            loop {
                s += STATE_SIZE;
                hi_cnt = hi_cnt.wrapping_add(self.freq(s));
                if hi_cnt > count {
                    self.range_decode(inp, hi_cnt.wrapping_sub(self.freq(s)), self.freq(s));
                    self.found_state = s;
                    let symbol = self.sym(s);
                    self.update1();
                    return symbol as i32;
                }
                i -= 1;
                if i == 0 {
                    break;
                }
            }
            if count >= summ {
                return -2;
            }
            self.range_decode(inp, hi_cnt, summ.wrapping_sub(hi_cnt));
            char_mask[self.sym(s) as usize] = 0;
            i = self.num_stats(mc);
            loop {
                s -= STATE_SIZE;
                char_mask[self.sym(s) as usize] = 0;
                i -= 1;
                if i == 0 {
                    break;
                }
            }
        } else {
            // Ppmd8_GetBinSumm
            let one = Self::one_state(mc);
            let row = usize::from(self.ns2indx[self.freq(one) as usize - 1]);
            let sfx = self.suffix(mc);
            let col = usize::from(self.ns2bsindx[self.num_stats(sfx) as usize])
                + self.prev_success as usize
                + self.flags(mc) as usize
                + (((self.run_length >> 26) & 0x20) as usize);
            let prob = u32::from(self.bin_summ[row][col]);
            self.range >>= 14;
            if self.range == 0 {
                // DEVIATION: the C divides by zero here (corrupt data).
                return -2;
            }
            if self.code / self.range < prob {
                self.range_decode(inp, 0, prob);
                self.bin_summ[row][col] = ppmd_update_prob_0(prob) as u16;
                let os = Self::one_state(self.min_context);
                self.found_state = os;
                let symbol = self.sym(os);
                self.update_bin();
                return symbol as i32;
            }
            self.range_decode(inp, prob, (1 << 14) - prob);
            let np = ppmd_update_prob_1(prob) as u16;
            self.bin_summ[row][col] = np;
            self.init_esc = PPMD8_K_EXP_ESCAPE[usize::from(np >> 10)];
            char_mask[self.sym(Self::one_state(self.min_context)) as usize] = 0;
            self.prev_success = 0;
        }
        loop {
            let mut ps = [0u32; 256];
            let num_masked = self.num_stats(self.min_context);
            loop {
                self.order_fall += 1;
                let sfx = self.suffix(self.min_context);
                if sfx == 0 {
                    return -1;
                }
                self.min_context = sfx;
                if self.num_stats(sfx) != num_masked {
                    break;
                }
            }
            let mc = self.min_context;
            let mut hi_cnt = 0u32;
            let mut s = self.stats(mc);
            let mut i = 0usize;
            let num = self.num_stats(mc).wrapping_sub(num_masked) as usize;
            loop {
                if char_mask[self.sym(s) as usize] != 0 {
                    hi_cnt = hi_cnt.wrapping_add(self.freq(s));
                    ps[i] = s;
                    i += 1;
                } else {
                    ps[i] = s;
                }
                s += STATE_SIZE;
                if i == num {
                    break;
                }
            }

            let (see, esc) = self.make_esc_freq(num_masked);
            let freq_sum = esc.wrapping_add(hi_cnt);
            let count = self.get_threshold(freq_sum);

            if count < hi_cnt {
                let mut pps = 0usize;
                let mut acc = 0u32;
                loop {
                    acc = acc.wrapping_add(self.freq(ps[pps]));
                    if acc > count {
                        break;
                    }
                    pps += 1;
                }
                hi_cnt = acc;
                let s = ps[pps];
                self.range_decode(inp, hi_cnt.wrapping_sub(self.freq(s)), self.freq(s));
                self.see_mut(see).update();
                self.found_state = s;
                let symbol = self.sym(s);
                self.update2();
                return symbol as i32;
            }
            if count >= freq_sum {
                return -2;
            }
            self.range_decode(inp, hi_cnt, freq_sum.wrapping_sub(hi_cnt));
            let sm = self.see_mut(see);
            sm.summ = sm.summ.wrapping_add(freq_sum as u16);
            loop {
                i -= 1;
                char_mask[self.sym(ps[i]) as usize] = 0;
                if i == 0 {
                    break;
                }
            }
        }
    }
}
