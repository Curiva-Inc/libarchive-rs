//! PPMd var.H codec (used by 7-Zip and RAR).
//!
//! C: libarchive/archive_ppmd7.c, archive_ppmd7_private.h.
//! Based on 7-Zip's Ppmd7.c (Igor Pavlov, public domain) and PPMd var.H
//! (Dmitry Shkarin, public domain).
//!
//! The model lives in one byte arena exactly like the C: contexts, states
//! and free-list nodes overlay the arena at 32-bit offsets from `Base`
//! (offset 0 is NULL).  Layouts (little-endian, packed):
//!
//! * context (12 bytes): `NumStats:u16 @0`, `SummFreq:u16 @2`, `Stats:u32 @4`,
//!   `Suffix:u32 @8`; a context with one state keeps it inline at offset 2
//!   (`Ppmd7Context_OneState`);
//! * state (6 bytes): `Symbol:u8`, `Freq:u8`, `SuccessorLow:u16`,
//!   `SuccessorHigh:u16`;
//! * free node (12 bytes): `Stamp:u16 @0`, `NU:u16 @2`, `Next:u32 @4`,
//!   `Prev:u32 @8` (a free-list link is the `u32` at offset 0).
//!
//! DEVIATIONS (only on inputs where the C divides by zero or spins forever,
//! never on a valid stream): the RAR range coder reports a corrupt stream
//! (`decode_symbol` returns -2) instead of dividing by zero or looping when
//! its range collapses to 0.

#![allow(clippy::needless_range_loop)] // index loops mirror the C loops

use crate::ppmd_util::{
    alloc_zeroed_vec, ppmd_update_prob_0, ppmd_update_prob_1, Arena, ByteIn, ByteOut, PpmdSee,
    PPMD_BIN_SCALE, PPMD_NUM_INDEXES, PPMD_PERIOD_BITS, STATE_SIZE, UNIT_SIZE,
};

pub const PPMD7_MIN_ORDER: u32 = 2;
pub const PPMD7_MAX_ORDER: u32 = 64;
pub const PPMD7_MIN_MEM_SIZE: u32 = 1 << 11;
pub const PPMD7_MAX_MEM_SIZE: u32 = 0xFFFF_FFFF - 12 * 3;

const MAX_FREQ: u32 = 124;
const K_TOP_VALUE: u32 = 1 << 24;

static K_INIT_BIN_ESC: [u32; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];
static PPMD7_K_EXP_ESCAPE: [u32; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];

/// Where `MakeEscFreq` found its SEE context.
#[derive(Clone, Copy)]
enum SeeRef {
    Dummy,
    Idx(usize),
}

/// The PPMd7 model (`CPpmd7`).
pub struct Ppmd7 {
    a: Arena,
    min_context: u32,
    max_context: u32,
    found_state: u32,
    order_fall: u32,
    init_esc: u32,
    prev_success: u32,
    max_order: u32,
    hi_bits_flag: u32,
    run_length: i32,
    init_rl: i32,

    size: u32,
    glue_count: u32,
    lo_unit: u32,
    hi_unit: u32,
    text: u32,
    units_start: u32,
    align_offset: u32,

    indx2units: [u8; PPMD_NUM_INDEXES],
    units2indx: [u8; 128],
    free_list: [u32; PPMD_NUM_INDEXES],
    ns2indx: [u8; 256],
    ns2bsindx: [u8; 256],
    hb2flag: [u8; 256],
    dummy_see: PpmdSee,
    see: [[PpmdSee; 16]; 25],
    bin_summ: [[u16; 64]; 128],
}

impl Default for Ppmd7 {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn u2b(nu: u32) -> u32 {
    nu.wrapping_mul(UNIT_SIZE)
}

impl Ppmd7 {
    /// `Ppmd7_Construct`
    // C: libarchive/archive_ppmd7.c:90
    pub fn new() -> Ppmd7 {
        let mut p = Ppmd7 {
            a: Arena { mem: Vec::new() },
            min_context: 0,
            max_context: 0,
            found_state: 0,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order: 0,
            hi_bits_flag: 0,
            run_length: 0,
            init_rl: 0,
            size: 0,
            glue_count: 0,
            lo_unit: 0,
            hi_unit: 0,
            text: 0,
            units_start: 0,
            align_offset: 0,
            indx2units: [0; PPMD_NUM_INDEXES],
            units2indx: [0; 128],
            free_list: [0; PPMD_NUM_INDEXES],
            ns2indx: [0; 256],
            ns2bsindx: [0; 256],
            hb2flag: [0; 256],
            dummy_see: PpmdSee::default(),
            see: [[PpmdSee::default(); 16]; 25],
            bin_summ: [[0; 64]; 128],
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

        for i in 0..3 {
            p.ns2indx[i] = i as u8;
        }
        let (mut m, mut k) = (3u32, 1u32);
        for i in 3..256 {
            p.ns2indx[i] = m as u8;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 2;
            }
        }

        for v in &mut p.hb2flag[0x40..0x100] {
            *v = 8;
        }
        p
    }

    /// `Ppmd7_WasAllocated`
    pub fn was_allocated(&self) -> bool {
        !self.a.mem.is_empty()
    }

    /// Set `InitEsc` (libarchive's RAR reader assigns it from the stream header
    /// before the model is (re)initialised).
    pub fn set_init_esc(&mut self, v: u32) {
        self.init_esc = v;
    }

    /// `Ppmd7_Free`
    // C: libarchive/archive_ppmd7.c:121
    pub fn free(&mut self) {
        self.a.mem = Vec::new();
        self.size = 0;
    }

    /// `Ppmd7_Alloc`: reserve model memory of `size` bytes.  Returns false
    /// if the size is below one unit or the memory is not available.
    // C: libarchive/archive_ppmd7.c:128
    pub fn alloc(&mut self, size: u32) -> bool {
        if self.a.mem.is_empty() || self.size != size {
            // RestartModel() below assumes that p->Size >= UNIT_SIZE.
            if size < UNIT_SIZE {
                return false;
            }
            self.free();
            self.align_offset = 4 - (size & 3);
            let total = self.align_offset as usize + size as usize + UNIT_SIZE as usize;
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
        self.a.r16(c)
    }
    #[inline]
    fn set_num_stats(&mut self, c: u32, v: u32) {
        self.a.w16(c, v)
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
    /// Copy a 6-byte state.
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
        self.a.r16(n)
    }
    #[inline]
    fn node_nu(&self, n: u32) -> u32 {
        self.a.r16(n + 2)
    }
    #[inline]
    fn node_next(&self, n: u32) -> u32 {
        self.a.r32(n + 4)
    }
    #[inline]
    fn node_prev(&self, n: u32) -> u32 {
        self.a.r32(n + 8)
    }

    // ---- memory allocator ----

    // C: libarchive/archive_ppmd7.c:158 (InsertNode)
    fn insert_node(&mut self, node: u32, indx: usize) {
        self.a.w32(node, self.free_list[indx]);
        self.free_list[indx] = node;
    }

    // C: libarchive/archive_ppmd7.c:164 (RemoveNode)
    fn remove_node(&mut self, indx: usize) -> u32 {
        let node = self.free_list[indx];
        self.free_list[indx] = self.a.r32(node);
        node
    }

    // C: libarchive/archive_ppmd7.c:172 (SplitBlock)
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

    // C: libarchive/archive_ppmd7.c:184 (GlueFreeBlocks)
    fn glue_free_blocks(&mut self) {
        let head = self.align_offset + self.size;
        let mut n = head;

        self.glue_count = 255;

        // Create doubly-linked list of free blocks.
        for i in 0..PPMD_NUM_INDEXES {
            let nu = self.i2u(i);
            let mut next = self.free_list[i];
            self.free_list[i] = 0;
            while next != 0 {
                let node = next;
                self.a.w32(node + 4, n); // node->Next = n
                self.a.w32(n + 8, next); // NODE(n)->Prev = next
                n = next;
                next = self.a.r32(node);
                self.a.w16(node, 0); // Stamp
                self.a.w16(node + 2, nu); // NU
            }
        }
        self.a.w16(head, 1); // NODE(head)->Stamp = 1
        self.a.w32(head + 4, n); // NODE(head)->Next = n
        self.a.w32(n + 8, head); // NODE(n)->Prev = head
        if self.lo_unit != self.hi_unit {
            self.a.w16(self.lo_unit, 1);
        }

        // Glue free blocks.
        while n != head {
            let node = n;
            let mut nu = self.node_nu(node);
            loop {
                let node2 = n.wrapping_add(nu.wrapping_mul(UNIT_SIZE));
                nu = nu.wrapping_add(self.node_nu(node2));
                if self.node_stamp(node2) != 0 || nu >= 0x10000 {
                    break;
                }
                let (prev2, next2) = (self.node_prev(node2), self.node_next(node2));
                self.a.w32(prev2 + 4, next2); // NODE(node2->Prev)->Next = node2->Next
                self.a.w32(next2 + 8, prev2); // NODE(node2->Next)->Prev = node2->Prev
                self.a.w16(node + 2, nu);
            }
            n = self.node_next(node);
        }

        // Fill lists of free blocks.
        n = self.node_next(head);
        while n != head {
            let mut node = n;
            let next = self.node_next(node);
            let mut nu = self.node_nu(node);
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
            n = next;
        }
    }

    // C: libarchive/archive_ppmd7.c:262 (AllocUnitsRare); returns 0 for NULL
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

    // C: libarchive/archive_ppmd7.c:288 (AllocUnits); returns 0 for NULL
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

    // C: libarchive/archive_ppmd7.c:312 (ShrinkUnits)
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

    // C: libarchive/archive_ppmd7.c:333 (RestartModel)
    fn restart_model(&mut self) {
        self.free_list = [0; PPMD_NUM_INDEXES];
        self.text = self.align_offset;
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
        self.set_num_stats(mc, 256);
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

        for i in 0..128usize {
            for k in 0..8usize {
                let val = (PPMD_BIN_SCALE - K_INIT_BIN_ESC[k] / (i as u32 + 2)) as u16;
                let mut m = 0;
                while m < 64 {
                    self.bin_summ[i][k + m] = val;
                    m += 8;
                }
            }
        }

        for i in 0..25usize {
            for k in 0..16usize {
                let s = &mut self.see[i][k];
                s.shift = (PPMD_PERIOD_BITS - 4) as u8;
                s.summ = ((5 * i as u32 + 10) << s.shift) as u16;
                s.count = 4;
            }
        }
    }

    /// `Ppmd7_Init`
    // C: libarchive/archive_ppmd7.c:386
    pub fn init(&mut self, max_order: u32) {
        self.max_order = max_order;
        self.restart_model();
        self.dummy_see.shift = PPMD_PERIOD_BITS as u8;
        self.dummy_see.summ = 0; // unused
        self.dummy_see.count = 64; // unused
    }

    // C: libarchive/archive_ppmd7.c:394 (CreateSuccessors); returns 0 for NULL
    fn create_successors(&mut self, skip: bool) -> u32 {
        let mut c = self.min_context;
        let up_branch = self.successor(self.found_state);
        let mut ps = [0u32; PPMD7_MAX_ORDER as usize];
        let mut num_ps = 0usize;
        let found_sym = self.sym(self.found_state);

        if !skip {
            ps[num_ps] = self.found_state;
            num_ps += 1;
        }

        while self.suffix(c) != 0 {
            c = self.suffix(c);
            let mut s;
            if self.num_stats(c) != 1 {
                s = self.stats(c);
                while self.sym(s) != found_sym {
                    s += STATE_SIZE;
                }
            } else {
                s = Self::one_state(c);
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
        let up_freq = if self.num_stats(c) == 1 {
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
            1 + if 2 * cf <= s0 {
                u32::from(5 * cf > s0)
            } else {
                // The C divides unconditionally (s0 == 0 cannot happen in a
                // consistent model).
                (2 * cf + 3 * s0 - 1).checked_div(2 * s0).unwrap_or(0)
            }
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
            self.set_num_stats(c1, 1);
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

    // C: libarchive/archive_ppmd7.c:469 (UpdateModel)
    fn update_model(&mut self) {
        let mut f_successor = self.successor(self.found_state);
        let found_freq = self.freq(self.found_state);
        let found_sym = self.sym(self.found_state);

        if found_freq < MAX_FREQ / 4 && self.suffix(self.min_context) != 0 {
            let c = self.suffix(self.min_context);

            if self.num_stats(c) == 1 {
                let s = Self::one_state(c);
                if self.freq(s) < 32 {
                    let f = self.freq(s) + 1;
                    self.set_freq(s, f);
                }
            } else {
                let mut s = self.stats(c);
                if self.sym(s) != found_sym {
                    loop {
                        s += STATE_SIZE;
                        if self.sym(s) == found_sym {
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

        if self.order_fall == 0 {
            let c = self.create_successors(true);
            self.min_context = c;
            self.max_context = c;
            if c == 0 {
                self.restart_model();
                return;
            }
            let fs = self.found_state;
            self.set_successor(fs, c);
            return;
        }

        let sym = self.sym(self.found_state);
        self.a.w8(self.text, sym);
        self.text += 1;
        let mut successor = self.text;
        if self.text >= self.units_start {
            self.restart_model();
            return;
        }

        if f_successor != 0 {
            if f_successor <= successor {
                let cs = self.create_successors(false);
                if cs == 0 {
                    self.restart_model();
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
        } else {
            let fs = self.found_state;
            self.set_successor(fs, successor);
            f_successor = self.min_context;
        }

        let ns = self.num_stats(self.min_context);
        let found_freq = self.freq(self.found_state);
        let s0 = self
            .summ_freq(self.min_context)
            .wrapping_sub(ns)
            .wrapping_sub(found_freq - 1);

        let mut c = self.max_context;
        while c != self.min_context {
            let ns1 = self.num_stats(c);
            if ns1 != 1 {
                if ns1 & 1 == 0 {
                    // Expand for one UNIT.
                    let old_nu = ns1 >> 1;
                    let i = self.u2i(old_nu);
                    if i != self.u2i(old_nu + 1) {
                        let ptr = self.alloc_units(i + 1);
                        if ptr == 0 {
                            self.restart_model();
                            return;
                        }
                        let old_ptr = self.stats(c);
                        self.a.copy(ptr, old_ptr, old_nu * UNIT_SIZE);
                        self.insert_node(old_ptr, i);
                        self.set_stats(c, ptr);
                    }
                }
                let sf = self.summ_freq(c);
                let add = u32::from(2 * ns1 < ns)
                    + 2 * (u32::from(4 * ns1 <= ns) & u32::from(sf <= 8 * ns1));
                self.set_summ_freq(c, sf + add);
            } else {
                let s = self.alloc_units(0);
                if s == 0 {
                    self.restart_model();
                    return;
                }
                self.copy_state(s, Self::one_state(c));
                self.set_stats(c, s);
                let f = self.freq(s);
                let nf = if f < MAX_FREQ / 4 - 1 {
                    f << 1
                } else {
                    MAX_FREQ - 4
                };
                self.set_freq(s, nf);
                let sf = nf + self.init_esc + u32::from(ns > 3);
                self.set_summ_freq(c, sf);
            }
            let sfc = self.summ_freq(c);
            let mut cf = 2u32.wrapping_mul(found_freq).wrapping_mul(sfc + 6);
            let sf = s0.wrapping_add(sfc);
            if cf < 6u32.wrapping_mul(sf) {
                cf = 1 + u32::from(cf > sf) + u32::from(cf >= 4u32.wrapping_mul(sf));
                self.set_summ_freq(c, sfc + 3);
            } else {
                cf = 4
                    + u32::from(cf >= 9u32.wrapping_mul(sf))
                    + u32::from(cf >= 12u32.wrapping_mul(sf))
                    + u32::from(cf >= 15u32.wrapping_mul(sf));
                self.set_summ_freq(c, sfc + cf);
            }
            {
                let s = self.stats(c) + ns1 * STATE_SIZE;
                self.set_successor(s, successor);
                self.a.w8(s, found_sym);
                self.a.w8(s + 1, cf);
                self.set_num_stats(c, ns1 + 1);
            }
            c = self.suffix(c);
        }
        self.max_context = f_successor;
        self.min_context = f_successor;
    }

    // C: libarchive/archive_ppmd7.c:632 (Rescale)
    fn rescale(&mut self) {
        let mc = self.min_context;
        let stats = self.stats(mc);
        let mut s = self.found_state;

        // Move the found state to the front.
        {
            let mut tmp = [0u8; STATE_SIZE as usize];
            tmp.copy_from_slice(&self.a.mem[s as usize..(s + STATE_SIZE) as usize]);
            while s != stats {
                self.copy_state(s, s - STATE_SIZE);
                s -= STATE_SIZE;
            }
            self.a.mem[s as usize..(s + STATE_SIZE) as usize].copy_from_slice(&tmp);
        }
        let mut esc_freq = self.summ_freq(mc).wrapping_sub(self.freq(s));
        let adder = u32::from(self.order_fall != 0);
        let nf = (self.freq(s) + 4) & 0xFF;
        self.set_freq(s, (nf + adder) >> 1);
        let mut sum_freq = self.freq(s);

        let mut i = self.num_stats(mc) - 1;
        loop {
            s += STATE_SIZE;
            esc_freq = esc_freq.wrapping_sub(self.freq(s));
            let nf = (self.freq(s) + adder) >> 1;
            self.set_freq(s, nf);
            sum_freq += nf;
            if self.freq(s) > self.freq(s - STATE_SIZE) {
                let mut s1 = s;
                let mut tmp = [0u8; STATE_SIZE as usize];
                tmp.copy_from_slice(&self.a.mem[s1 as usize..(s1 + STATE_SIZE) as usize]);
                let tmp_freq = u32::from(tmp[1]);
                loop {
                    self.copy_state(s1, s1 - STATE_SIZE);
                    s1 -= STATE_SIZE;
                    if s1 == stats || tmp_freq <= self.freq(s1 - STATE_SIZE) {
                        break;
                    }
                }
                self.a.mem[s1 as usize..(s1 + STATE_SIZE) as usize].copy_from_slice(&tmp);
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
            self.set_num_stats(mc, num_stats - i);
            if self.num_stats(mc) == 1 {
                let mut tmp = [0u8; STATE_SIZE as usize];
                tmp.copy_from_slice(&self.a.mem[stats as usize..(stats + STATE_SIZE) as usize]);
                let mut tf = u32::from(tmp[1]);
                loop {
                    tf -= tf >> 1;
                    esc_freq >>= 1;
                    if esc_freq <= 1 {
                        break;
                    }
                }
                tmp[1] = tf as u8;
                let idx = self.u2i((num_stats + 1) >> 1);
                self.insert_node(stats, idx);
                let os = Self::one_state(mc);
                self.found_state = os;
                self.a.mem[os as usize..(os + STATE_SIZE) as usize].copy_from_slice(&tmp);
                return;
            }
            let n0 = (num_stats + 1) >> 1;
            let n1 = (self.num_stats(mc) + 1) >> 1;
            if n0 != n1 {
                let ns = self.shrink_units(stats, n0, n1);
                self.set_stats(mc, ns);
            }
        }
        self.set_summ_freq(
            mc,
            sum_freq.wrapping_add(esc_freq).wrapping_sub(esc_freq >> 1),
        );
        self.found_state = self.stats(mc);
    }

    // C: libarchive/archive_ppmd7.c:716 (Ppmd7_MakeEscFreq)
    fn make_esc_freq(&mut self, num_masked: u32) -> (SeeRef, u32) {
        let mc = self.min_context;
        let ns = self.num_stats(mc);
        let non_masked = ns.wrapping_sub(num_masked);
        if ns != 256 {
            let row = usize::from(self.ns2indx[non_masked as usize - 1]);
            let sfx_ns = self.num_stats(self.suffix(mc));
            let col = u32::from(non_masked < sfx_ns.wrapping_sub(ns))
                + 2 * u32::from(self.summ_freq(mc) < 11 * ns)
                + 4 * u32::from(num_masked > non_masked)
                + self.hi_bits_flag;
            let idx = row * 16 + col as usize;
            let see = &mut self.see[idx / 16][idx % 16];
            let r = u32::from(see.summ) >> see.shift;
            see.summ = see.summ.wrapping_sub(r as u16);
            (SeeRef::Idx(idx), r + u32::from(r == 0))
        } else {
            (SeeRef::Dummy, 1)
        }
    }

    fn see_mut(&mut self, r: SeeRef) -> &mut PpmdSee {
        match r {
            SeeRef::Dummy => &mut self.dummy_see,
            SeeRef::Idx(i) => &mut self.see[i / 16][i % 16],
        }
    }

    // C: libarchive/archive_ppmd7.c:745 (NextContext)
    fn next_context(&mut self) {
        let c = self.successor(self.found_state);
        if self.order_fall == 0 && c > self.text {
            self.min_context = c;
            self.max_context = c;
        } else {
            self.update_model();
        }
    }

    // C: libarchive/archive_ppmd7.c:754 (Ppmd7_Update1)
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

    // C: libarchive/archive_ppmd7.c:768 (Ppmd7_Update1_0)
    fn update1_0(&mut self) {
        let fs = self.found_state;
        let mc = self.min_context;
        self.prev_success = u32::from(2 * self.freq(fs) > self.summ_freq(mc));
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

    // C: libarchive/archive_ppmd7.c:777 (Ppmd7_UpdateBin)
    fn update_bin(&mut self) {
        let fs = self.found_state;
        let f = self.freq(fs);
        self.set_freq(fs, f + u32::from(f < 128));
        self.prev_success = 1;
        self.run_length = self.run_length.wrapping_add(1);
        self.next_context();
    }

    // C: libarchive/archive_ppmd7.c:785 (Ppmd7_Update2)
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
    }

    /// Index into `bin_summ` for the current binary context, setting
    /// `hi_bits_flag` as the C macro `Ppmd7_GetBinSumm` does.
    fn get_bin_summ(&mut self) -> (usize, usize) {
        let mc = self.min_context;
        let one = Self::one_state(mc);
        let row = self.freq(one) as usize - 1;
        self.hi_bits_flag = u32::from(self.hb2flag[self.sym(self.found_state) as usize]);
        let sfx = self.suffix(mc);
        let col = self.prev_success
            + u32::from(self.ns2bsindx[self.num_stats(sfx) as usize - 1])
            + self.hi_bits_flag
            + 2 * u32::from(self.hb2flag[self.sym(one) as usize])
            + (((self.run_length >> 26) & 0x20) as u32);
        (row, col as usize)
    }

    /// `Ppmd7_DecodeSymbol`: returns the decoded byte, -1 for the end mark
    /// and -2 for a data error.
    // C: libarchive/archive_ppmd7.c:937 (Ppmd7_DecodeSymbol)
    pub fn decode_symbol<R: Ppmd7RangeDecoder>(&mut self, rc: &mut R) -> i32 {
        let mut char_mask = [0xFFu8; 256];
        let mc = self.min_context;
        if self.num_stats(mc) != 1 {
            let mut s = self.stats(mc);
            let summ = self.summ_freq(mc);
            let count = rc.get_threshold(summ);
            let mut hi_cnt = self.freq(s);
            if count < hi_cnt {
                rc.decode(0, self.freq(s));
                self.found_state = s;
                let symbol = self.sym(s);
                self.update1_0();
                return symbol as i32;
            }
            self.prev_success = 0;
            let mut i = self.num_stats(mc) - 1;
            loop {
                s += STATE_SIZE;
                hi_cnt = hi_cnt.wrapping_add(self.freq(s));
                if hi_cnt > count {
                    rc.decode(hi_cnt.wrapping_sub(self.freq(s)), self.freq(s));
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
            self.hi_bits_flag = u32::from(self.hb2flag[self.sym(self.found_state) as usize]);
            rc.decode(hi_cnt, summ.wrapping_sub(hi_cnt));
            char_mask[self.sym(s) as usize] = 0;
            i = self.num_stats(mc) - 1;
            loop {
                s -= STATE_SIZE;
                char_mask[self.sym(s) as usize] = 0;
                i -= 1;
                if i == 0 {
                    break;
                }
            }
        } else {
            let (row, col) = self.get_bin_summ();
            let prob = u32::from(self.bin_summ[row][col]);
            if rc.decode_bit(prob) == 0 {
                self.bin_summ[row][col] = ppmd_update_prob_0(prob) as u16;
                let os = Self::one_state(self.min_context);
                self.found_state = os;
                let symbol = self.sym(os);
                self.update_bin();
                return symbol as i32;
            }
            let np = ppmd_update_prob_1(prob) as u16;
            self.bin_summ[row][col] = np;
            self.init_esc = PPMD7_K_EXP_ESCAPE[usize::from(np >> 10)];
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
            let num = (self.num_stats(mc).wrapping_sub(num_masked)) as usize;
            loop {
                let k = char_mask[self.sym(s) as usize];
                if k != 0 {
                    hi_cnt = hi_cnt.wrapping_add(self.freq(s));
                    ps[i] = s;
                    i += 1;
                } else {
                    // C stores the state at ps[i] without advancing i.
                    ps[i] = s;
                }
                s += STATE_SIZE;
                if i == num {
                    break;
                }
            }

            let (see, esc) = self.make_esc_freq(num_masked);
            let freq_sum = esc.wrapping_add(hi_cnt);
            let count = rc.get_threshold(freq_sum);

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
                rc.decode(hi_cnt.wrapping_sub(self.freq(s)), self.freq(s));
                self.see_mut(see).update();
                self.found_state = s;
                let symbol = self.sym(s);
                self.update2();
                return symbol as i32;
            }
            if count >= freq_sum {
                return -2;
            }
            rc.decode(hi_cnt, freq_sum.wrapping_sub(hi_cnt));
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

    /// `Ppmd7_EncodeSymbol` (symbol -1 encodes the end mark).
    // C: libarchive/archive_ppmd7.c:1138 (Ppmd7_EncodeSymbol)
    pub fn encode_symbol<W: ByteOut>(&mut self, rc: &mut Ppmd7zRangeEnc<W>, symbol: i32) {
        let mut char_mask = [0xFFu8; 256];
        let mc = self.min_context;
        if self.num_stats(mc) != 1 {
            let mut s = self.stats(mc);
            let summ = self.summ_freq(mc);
            if self.sym(s) as i32 == symbol {
                rc.encode(0, self.freq(s), summ);
                self.found_state = s;
                self.update1_0();
                return;
            }
            self.prev_success = 0;
            let mut sum = self.freq(s);
            let mut i = self.num_stats(mc) - 1;
            loop {
                s += STATE_SIZE;
                if self.sym(s) as i32 == symbol {
                    rc.encode(sum, self.freq(s), summ);
                    self.found_state = s;
                    self.update1();
                    return;
                }
                sum = sum.wrapping_add(self.freq(s));
                i -= 1;
                if i == 0 {
                    break;
                }
            }

            self.hi_bits_flag = u32::from(self.hb2flag[self.sym(self.found_state) as usize]);
            char_mask[self.sym(s) as usize] = 0;
            i = self.num_stats(mc) - 1;
            loop {
                s -= STATE_SIZE;
                char_mask[self.sym(s) as usize] = 0;
                i -= 1;
                if i == 0 {
                    break;
                }
            }
            rc.encode(sum, summ.wrapping_sub(sum), summ);
        } else {
            let (row, col) = self.get_bin_summ();
            let prob = u32::from(self.bin_summ[row][col]);
            let s = Self::one_state(mc);
            if self.sym(s) as i32 == symbol {
                rc.encode_bit_0(prob);
                self.bin_summ[row][col] = ppmd_update_prob_0(prob) as u16;
                self.found_state = s;
                self.update_bin();
                return;
            } else {
                rc.encode_bit_1(prob);
                let np = ppmd_update_prob_1(prob) as u16;
                self.bin_summ[row][col] = np;
                self.init_esc = PPMD7_K_EXP_ESCAPE[usize::from(np >> 10)];
                char_mask[self.sym(s) as usize] = 0;
                self.prev_success = 0;
            }
        }
        loop {
            let num_masked = self.num_stats(self.min_context);
            loop {
                self.order_fall += 1;
                let sfx = self.suffix(self.min_context);
                if sfx == 0 {
                    return; // EndMarker (symbol = -1)
                }
                self.min_context = sfx;
                if self.num_stats(sfx) != num_masked {
                    break;
                }
            }

            let (see, esc_freq) = self.make_esc_freq(num_masked);
            let mc = self.min_context;
            let mut s = self.stats(mc);
            let mut sum = 0u32;
            let mut i = self.num_stats(mc);
            loop {
                let cur = self.sym(s);
                if cur as i32 == symbol {
                    let low = sum;
                    let s1 = s;
                    loop {
                        if char_mask[self.sym(s) as usize] != 0 {
                            sum = sum.wrapping_add(self.freq(s));
                        }
                        s += STATE_SIZE;
                        i -= 1;
                        if i == 0 {
                            break;
                        }
                    }
                    rc.encode(low, self.freq(s1), sum.wrapping_add(esc_freq));
                    self.see_mut(see).update();
                    self.found_state = s1;
                    self.update2();
                    return;
                }
                if char_mask[cur as usize] != 0 {
                    sum = sum.wrapping_add(self.freq(s));
                }
                char_mask[cur as usize] = 0;
                s += STATE_SIZE;
                i -= 1;
                if i == 0 {
                    break;
                }
            }

            rc.encode(sum, esc_freq, sum.wrapping_add(esc_freq));
            let sm = self.see_mut(see);
            sm.summ = sm.summ.wrapping_add(sum.wrapping_add(esc_freq) as u16);
        }
    }
}

// ---------------------------------------------------------------------------
// Range decoder
// ---------------------------------------------------------------------------

/// `IPpmd7_RangeDec`
pub trait Ppmd7RangeDecoder {
    fn get_threshold(&mut self, total: u32) -> u32;
    fn decode(&mut self, start: u32, size: u32);
    fn decode_bit(&mut self, size0: u32) -> u32;
}

/// Range decoder for 7z (`Ppmd7z_RangeDec`) or RAR (`PpmdRAR_RangeDec`)
/// streams (`CPpmd7z_RangeDec`).
pub struct Ppmd7RangeDec<S: ByteIn> {
    pub range: u32,
    pub code: u32,
    pub low: u32,
    pub bottom: u32,
    pub stream: S,
    rar: bool,
}

impl<S: ByteIn> Ppmd7RangeDec<S> {
    /// `Ppmd7z_RangeDec_CreateVTable`: a decoder for 7z streams.
    pub fn new_7z(stream: S) -> Self {
        Ppmd7RangeDec {
            range: 0,
            code: 0,
            low: 0,
            bottom: 0,
            stream,
            rar: false,
        }
    }

    /// `PpmdRAR_RangeDec_CreateVTable`: a decoder for RAR streams.
    pub fn new_rar(stream: S) -> Self {
        Ppmd7RangeDec {
            range: 0,
            code: 0,
            low: 0,
            bottom: 0,
            stream,
            rar: true,
        }
    }

    // C: libarchive/archive_ppmd7.c:793 (Ppmd_RangeDec_Init)
    fn range_dec_init(&mut self) -> bool {
        self.low = 0;
        self.bottom = 0;
        self.range = 0xFFFF_FFFF;
        for _ in 0..4 {
            self.code = (self.code << 8) | u32::from(self.stream.read_byte());
        }
        self.code < 0xFFFF_FFFF
    }

    /// `Ppmd7z_RangeDec_Init` / `PpmdRAR_RangeDec_Init` (per the mode the
    /// decoder was created in).  Returns false on a bad stream header.
    // C: libarchive/archive_ppmd7.c:803, :809
    pub fn init(&mut self) -> bool {
        if self.rar {
            if !self.range_dec_init() {
                return false;
            }
            self.bottom = 0x8000;
            true
        } else {
            if self.stream.read_byte() != 0 {
                return false;
            }
            self.range_dec_init()
        }
    }

    /// `Ppmd7z_RangeDec_IsFinishedOK`
    pub fn is_finished_ok(&self) -> bool {
        self.code == 0
    }

    // C: libarchive/archive_ppmd7.c:825 (Range_Normalize)
    fn normalize(&mut self) {
        loop {
            if (self.low ^ self.low.wrapping_add(self.range)) >= K_TOP_VALUE {
                if self.range >= self.bottom {
                    break;
                } else {
                    self.range = self.low.wrapping_neg() & self.bottom.wrapping_sub(1);
                }
            } else if self.range == 0 && self.low == 0 {
                // DEVIATION: the C spins forever here (corrupt RAR data).
                break;
            }
            self.code = (self.code << 8) | u32::from(self.stream.read_byte());
            self.range <<= 8;
            self.low <<= 8;
        }
    }
}

impl<S: ByteIn> Ppmd7RangeDecoder for Ppmd7RangeDec<S> {
    // C: libarchive/archive_ppmd7.c:819 (Range_GetThreshold)
    fn get_threshold(&mut self, total: u32) -> u32 {
        self.range /= total;
        if self.range == 0 {
            // DEVIATION: the C divides by zero (corrupt RAR data); report a
            // value no valid model accepts so the decoder returns -2.
            return u32::MAX;
        }
        self.code.wrapping_sub(self.low) / self.range
    }

    // C: libarchive/archive_ppmd7.c:845 (Range_Decode_7z / Range_Decode_RAR)
    fn decode(&mut self, start: u32, size: u32) {
        if self.rar {
            self.low = self.low.wrapping_add(start.wrapping_mul(self.range));
        } else {
            self.code = self.code.wrapping_sub(start.wrapping_mul(self.range));
        }
        self.range = self.range.wrapping_mul(size);
        self.normalize();
    }

    // C: libarchive/archive_ppmd7.c:861 (Range_DecodeBit_7z / Range_DecodeBit_RAR)
    fn decode_bit(&mut self, size0: u32) -> u32 {
        if self.rar {
            let value = self.get_threshold(PPMD_BIN_SCALE);
            if value < size0 {
                self.decode(0, size0);
                0
            } else {
                self.decode(size0, PPMD_BIN_SCALE - size0);
                1
            }
        } else {
            let new_bound = (self.range >> 14).wrapping_mul(size0);
            let symbol;
            if self.code < new_bound {
                symbol = 0;
                self.range = new_bound;
            } else {
                symbol = 1;
                self.code = self.code.wrapping_sub(new_bound);
                self.range = self.range.wrapping_sub(new_bound);
            }
            self.normalize();
            symbol
        }
    }
}

// ---------------------------------------------------------------------------
// Range encoder (7z flavour)
// ---------------------------------------------------------------------------

/// `CPpmd7z_RangeEnc`
pub struct Ppmd7zRangeEnc<W: ByteOut> {
    pub low: u64,
    pub range: u32,
    pub cache: u8,
    pub cache_size: u64,
    pub stream: W,
}

impl<W: ByteOut> Ppmd7zRangeEnc<W> {
    /// `Ppmd7z_RangeEnc_Init`
    // C: libarchive/archive_ppmd7.c:1058
    pub fn new(stream: W) -> Self {
        Ppmd7zRangeEnc {
            low: 0,
            range: 0xFFFF_FFFF,
            cache: 0,
            cache_size: 1,
            stream,
        }
    }

    // C: libarchive/archive_ppmd7.c:1066 (RangeEnc_ShiftLow)
    fn shift_low(&mut self) {
        if (self.low as u32) < 0xFF00_0000 || (self.low >> 32) as u32 != 0 {
            let mut temp = self.cache;
            loop {
                self.stream
                    .write_byte(temp.wrapping_add((self.low >> 32) as u8));
                temp = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = ((self.low as u32) >> 24) as u8;
        }
        self.cache_size += 1;
        self.low = u64::from((self.low as u32) << 8);
    }

    // C: libarchive/archive_ppmd7.c:1081 (RangeEnc_Encode)
    fn encode(&mut self, start: u32, size: u32, total: u32) {
        self.range /= total;
        self.low = self
            .low
            .wrapping_add(u64::from(start) * u64::from(self.range));
        self.range = self.range.wrapping_mul(size);
        while self.range < K_TOP_VALUE {
            self.range <<= 8;
            self.shift_low();
        }
    }

    // C: libarchive/archive_ppmd7.c:1092 (RangeEnc_EncodeBit_0)
    fn encode_bit_0(&mut self, size0: u32) {
        self.range = (self.range >> 14).wrapping_mul(size0);
        while self.range < K_TOP_VALUE {
            self.range <<= 8;
            self.shift_low();
        }
    }

    // C: libarchive/archive_ppmd7.c:1102 (RangeEnc_EncodeBit_1)
    fn encode_bit_1(&mut self, size0: u32) {
        let new_bound = (self.range >> 14).wrapping_mul(size0);
        self.low = self.low.wrapping_add(u64::from(new_bound));
        self.range -= new_bound;
        while self.range < K_TOP_VALUE {
            self.range <<= 8;
            self.shift_low();
        }
    }

    /// `Ppmd7z_RangeEnc_FlushData`
    // C: libarchive/archive_ppmd7.c:1114
    pub fn flush_data(&mut self) {
        for _ in 0..5 {
            self.shift_low();
        }
    }
}
