//! Compression back end and per-stream encoder state
//! (C: bzip2-1.0.8/compress.c plus the compression half of bzlib.c).

use crate::blocksort::{block_sort, SortScratch};
use crate::crctable::BZ2_CRC32_TABLE;
use crate::huffman::{hb_assign_codes, hb_make_code_lengths};
use crate::{
    BZ_G_SIZE, BZ_HDR_0, BZ_HDR_B, BZ_HDR_H, BZ_HDR_Z, BZ_MAX_ALPHA_SIZE, BZ_MAX_SELECTORS,
    BZ_N_GROUPS, BZ_N_ITERS, BZ_N_OVERSHOOT, BZ_RUNA, BZ_RUNB,
};

pub(crate) const BZ_M_IDLE: i32 = 1;
pub(crate) const BZ_M_RUNNING: i32 = 2;
pub(crate) const BZ_M_FLUSHING: i32 = 3;
pub(crate) const BZ_M_FINISHING: i32 = 4;

pub(crate) const BZ_S_OUTPUT: i32 = 1;
pub(crate) const BZ_S_INPUT: i32 = 2;

const BZ_LESSER_ICOST: u8 = 0;
const BZ_GREATER_ICOST: u8 = 15;

#[inline]
pub(crate) fn update_crc(crc: u32, ch: u8) -> u32 {
    (crc << 8) ^ BZ2_CRC32_TABLE[((crc >> 24) ^ u32::from(ch)) as usize]
}

/// Encoder state ("EState").
pub(crate) struct EState {
    pub mode: i32,
    pub state: i32,
    pub avail_in_expect: u32,

    // block sorting storage (arr1 / arr2 / ftab of the C)
    ptr: Vec<u32>,
    block: Vec<u8>,
    mtfv: Vec<u16>,
    ftab: Vec<u32>,
    scratch: SortScratch,
    zbits: Vec<u8>,
    orig_ptr: i32,

    work_factor: i32,

    // run-length encoding of the input
    state_in_ch: u32,
    state_in_len: i32,

    nblock: i32,
    nblock_max: i32,
    pub state_out_pos: i32,

    n_in_use: i32,
    in_use: [bool; 256],
    unseq_to_seq: [u8; 256],

    bs_buff: u32,
    bs_live: i32,

    block_crc: u32,
    combined_crc: u32,

    #[allow(dead_code)]
    verbosity: i32,
    block_no: i32,
    block_size_100k: i32,

    n_mtf: i32,
    mtf_freq: [i32; BZ_MAX_ALPHA_SIZE],
    selector: Vec<u8>,
    selector_mtf: Vec<u8>,
    len: [[u8; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
    code: [[i32; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
    rfreq: [[i32; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
}

impl EState {
    /// C: bzlib.c:139 `BZ2_bzCompressInit` (state part). Parameters already validated.
    pub fn new(block_size_100k: i32, verbosity: i32, work_factor: i32) -> Option<Box<EState>> {
        let n = 100_000usize * block_size_100k as usize;

        let mut ptr: Vec<u32> = Vec::new();
        ptr.try_reserve_exact(n).ok()?;
        ptr.resize(n, 0);
        let mut block: Vec<u8> = Vec::new();
        block.try_reserve_exact(n + BZ_N_OVERSHOOT as usize).ok()?;
        block.resize(n + BZ_N_OVERSHOOT as usize, 0);
        let mut ftab: Vec<u32> = Vec::new();
        ftab.try_reserve_exact(65537).ok()?;
        ftab.resize(65537, 0);

        let mut s = Box::new(EState {
            mode: BZ_M_RUNNING,
            state: BZ_S_INPUT,
            avail_in_expect: 0,
            ptr,
            block,
            mtfv: Vec::new(),
            ftab,
            scratch: SortScratch {
                quadrant: Vec::new(),
                eclass: Vec::new(),
            },
            zbits: Vec::new(),
            orig_ptr: 0,
            work_factor,
            state_in_ch: 256,
            state_in_len: 0,
            nblock: 0,
            nblock_max: 100_000 * block_size_100k - 19,
            state_out_pos: 0,
            n_in_use: 0,
            in_use: [false; 256],
            unseq_to_seq: [0; 256],
            bs_buff: 0,
            bs_live: 0,
            block_crc: 0xffff_ffff,
            combined_crc: 0,
            verbosity,
            block_no: 0,
            block_size_100k,
            n_mtf: 0,
            mtf_freq: [0; BZ_MAX_ALPHA_SIZE],
            selector: vec![0; BZ_MAX_SELECTORS],
            selector_mtf: vec![0; BZ_MAX_SELECTORS],
            len: [[0; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
            code: [[0; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
            rfreq: [[0; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
        });
        s.init_rl();
        s.prepare_new_block();
        Some(s)
    }

    pub fn num_z(&self) -> i32 {
        self.zbits.len() as i32
    }

    /// C: bzlib.c:94 `prepare_new_block`.
    pub fn prepare_new_block(&mut self) {
        self.nblock = 0;
        self.zbits.clear();
        self.state_out_pos = 0;
        self.block_crc = 0xffff_ffff;
        self.in_use = [false; 256];
        self.block_no += 1;
    }

    /// C: bzlib.c:109 `init_RL`.
    fn init_rl(&mut self) {
        self.state_in_ch = 256;
        self.state_in_len = 0;
    }

    /// C: bzlib.c:116 `isempty_RL`.
    pub fn isempty_rl(&self) -> bool {
        !(self.state_in_ch < 256 && self.state_in_len > 0)
    }

    /// C: bzlib.c:204 `add_pair_to_block`.
    fn add_pair_to_block(&mut self) {
        let ch = self.state_in_ch as u8;
        for _ in 0..self.state_in_len {
            self.block_crc = update_crc(self.block_crc, ch);
        }
        self.in_use[self.state_in_ch as usize] = true;
        let nb = self.nblock as usize;
        match self.state_in_len {
            1 => {
                self.block[nb] = ch;
                self.nblock += 1;
            }
            2 => {
                self.block[nb] = ch;
                self.block[nb + 1] = ch;
                self.nblock += 2;
            }
            3 => {
                self.block[nb] = ch;
                self.block[nb + 1] = ch;
                self.block[nb + 2] = ch;
                self.nblock += 3;
            }
            _ => {
                self.in_use[(self.state_in_len - 4) as usize] = true;
                self.block[nb] = ch;
                self.block[nb + 1] = ch;
                self.block[nb + 2] = ch;
                self.block[nb + 3] = ch;
                self.block[nb + 4] = (self.state_in_len - 4) as u8;
                self.nblock += 5;
            }
        }
    }

    /// C: bzlib.c:244 `flush_RL`.
    pub fn flush_rl(&mut self) {
        if self.state_in_ch < 256 {
            self.add_pair_to_block();
        }
        self.init_rl();
    }

    /// C: bzlib.c:252 `ADD_CHAR_TO_BLOCK`.
    #[inline]
    pub fn add_char_to_block(&mut self, zchh: u32) {
        if zchh != self.state_in_ch && self.state_in_len == 1 {
            let ch = self.state_in_ch as u8;
            self.block_crc = update_crc(self.block_crc, ch);
            self.in_use[self.state_in_ch as usize] = true;
            self.block[self.nblock as usize] = ch;
            self.nblock += 1;
            self.state_in_ch = zchh;
        } else if zchh != self.state_in_ch || self.state_in_len == 255 {
            if self.state_in_ch < 256 {
                self.add_pair_to_block();
            }
            self.state_in_ch = zchh;
            self.state_in_len = 1;
        } else {
            self.state_in_len += 1;
        }
    }

    /// C: bzlib.c:285 `copy_input_until_stop`.  Returns progress.
    pub fn copy_input_until_stop(
        &mut self,
        inp: &[u8],
        in_pos: &mut usize,
        total_in: &mut u64,
    ) -> bool {
        let mut progress_in = false;

        if self.mode == BZ_M_RUNNING {
            loop {
                if self.nblock >= self.nblock_max {
                    break;
                }
                if *in_pos >= inp.len() {
                    break;
                }
                progress_in = true;
                self.add_char_to_block(u32::from(inp[*in_pos]));
                *in_pos += 1;
                *total_in += 1;
            }
        } else {
            loop {
                if self.nblock >= self.nblock_max {
                    break;
                }
                if *in_pos >= inp.len() {
                    break;
                }
                if self.avail_in_expect == 0 {
                    break;
                }
                progress_in = true;
                self.add_char_to_block(u32::from(inp[*in_pos]));
                *in_pos += 1;
                *total_in += 1;
                self.avail_in_expect -= 1;
            }
        }
        progress_in
    }

    /// C: bzlib.c:338 `copy_output_until_stop`.  Returns progress.
    pub fn copy_output_until_stop(
        &mut self,
        out: &mut [u8],
        out_pos: &mut usize,
        total_out: &mut u64,
    ) -> bool {
        let mut progress_out = false;

        loop {
            if *out_pos >= out.len() {
                break;
            }
            if self.state_out_pos >= self.num_z() {
                break;
            }
            progress_out = true;
            out[*out_pos] = self.zbits[self.state_out_pos as usize];
            self.state_out_pos += 1;
            *out_pos += 1;
            *total_out += 1;
        }
        progress_out
    }

    /// C: bzlib.c:366 `handle_compress`.
    pub fn handle_compress(
        &mut self,
        inp: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        total_in: &mut u64,
        total_out: &mut u64,
    ) -> bool {
        let mut progress_in = false;
        let mut progress_out = false;

        loop {
            if self.state == BZ_S_OUTPUT {
                progress_out |= self.copy_output_until_stop(out, out_pos, total_out);
                if self.state_out_pos < self.num_z() {
                    break;
                }
                if self.mode == BZ_M_FINISHING && self.avail_in_expect == 0 && self.isempty_rl() {
                    break;
                }
                self.prepare_new_block();
                self.state = BZ_S_INPUT;
                if self.mode == BZ_M_FLUSHING && self.avail_in_expect == 0 && self.isempty_rl() {
                    break;
                }
            }

            if self.state == BZ_S_INPUT {
                progress_in |= self.copy_input_until_stop(inp, in_pos, total_in);
                if self.mode != BZ_M_RUNNING && self.avail_in_expect == 0 {
                    self.flush_rl();
                    self.compress_block(self.mode == BZ_M_FINISHING);
                    self.state = BZ_S_OUTPUT;
                } else if self.nblock >= self.nblock_max {
                    self.compress_block(false);
                    self.state = BZ_S_OUTPUT;
                } else if *in_pos >= inp.len() {
                    break;
                }
            }
        }

        progress_in || progress_out
    }

    // -----------------------------------------------------------------
    // Bit stream output (C: compress.c:32..)
    // -----------------------------------------------------------------

    fn bs_finish_write(&mut self) {
        while self.bs_live > 0 {
            self.zbits.push((self.bs_buff >> 24) as u8);
            self.bs_buff <<= 8;
            self.bs_live -= 8;
        }
    }

    #[inline]
    fn bs_w(&mut self, n: i32, v: u32) {
        while self.bs_live >= 8 {
            self.zbits.push((self.bs_buff >> 24) as u8);
            self.bs_buff <<= 8;
            self.bs_live -= 8;
        }
        self.bs_buff |= v << (32 - self.bs_live - n) as u32;
        self.bs_live += n;
    }

    fn bs_put_uint32(&mut self, u: u32) {
        self.bs_w(8, (u >> 24) & 0xff);
        self.bs_w(8, (u >> 16) & 0xff);
        self.bs_w(8, (u >> 8) & 0xff);
        self.bs_w(8, u & 0xff);
    }

    fn bs_put_uchar(&mut self, c: u8) {
        self.bs_w(8, u32::from(c));
    }

    // -----------------------------------------------------------------
    // The back end proper
    // -----------------------------------------------------------------

    /// C: compress.c:96 `makeMaps_e`.
    fn make_maps_e(&mut self) {
        self.n_in_use = 0;
        for i in 0..256 {
            if self.in_use[i] {
                self.unseq_to_seq[i] = self.n_in_use as u8;
                self.n_in_use += 1;
            }
        }
    }

    /// C: compress.c:108 `generateMTFValues`.
    fn generate_mtf_values(&mut self) {
        let mut yy = [0u8; 256];

        self.make_maps_e();
        let eob = self.n_in_use + 1;

        for i in 0..=eob as usize {
            self.mtf_freq[i] = 0;
        }

        let need = self.nblock as usize + 2;
        if self.mtfv.len() < need {
            self.mtfv.resize(need, 0);
        }

        let mut wr = 0usize;
        let mut z_pend = 0i32;
        for i in 0..self.n_in_use as usize {
            yy[i] = i as u8;
        }

        for i in 0..self.nblock as usize {
            let mut j = self.ptr[i] as i32 - 1;
            if j < 0 {
                j += self.nblock;
            }
            let ll_i = self.unseq_to_seq[usize::from(self.block[j as usize])];

            if yy[0] == ll_i {
                z_pend += 1;
            } else {
                if z_pend > 0 {
                    z_pend -= 1;
                    loop {
                        if z_pend & 1 != 0 {
                            self.mtfv[wr] = BZ_RUNB;
                            wr += 1;
                            self.mtf_freq[usize::from(BZ_RUNB)] += 1;
                        } else {
                            self.mtfv[wr] = BZ_RUNA;
                            wr += 1;
                            self.mtf_freq[usize::from(BZ_RUNA)] += 1;
                        }
                        if z_pend < 2 {
                            break;
                        }
                        z_pend = (z_pend - 2) / 2;
                    }
                    z_pend = 0;
                }
                {
                    let mut rtmp = yy[1];
                    yy[1] = yy[0];
                    let mut ryy_j = 1usize;
                    while ll_i != rtmp {
                        ryy_j += 1;
                        let rtmp2 = rtmp;
                        rtmp = yy[ryy_j];
                        yy[ryy_j] = rtmp2;
                    }
                    yy[0] = rtmp;
                    let j = ryy_j;
                    self.mtfv[wr] = (j + 1) as u16;
                    wr += 1;
                    self.mtf_freq[j + 1] += 1;
                }
            }
        }

        if z_pend > 0 {
            z_pend -= 1;
            loop {
                if z_pend & 1 != 0 {
                    self.mtfv[wr] = BZ_RUNB;
                    wr += 1;
                    self.mtf_freq[usize::from(BZ_RUNB)] += 1;
                } else {
                    self.mtfv[wr] = BZ_RUNA;
                    wr += 1;
                    self.mtf_freq[usize::from(BZ_RUNA)] += 1;
                }
                if z_pend < 2 {
                    break;
                }
                z_pend = (z_pend - 2) / 2;
            }
        }

        self.mtfv[wr] = eob as u16;
        wr += 1;
        self.mtf_freq[eob as usize] += 1;

        self.n_mtf = wr as i32;
    }

    /// C: compress.c:268 `sendMTFValues`.
    fn send_mtf_values(&mut self) {
        let alpha_size = (self.n_in_use + 2) as usize;

        for t in 0..BZ_N_GROUPS {
            for v in 0..alpha_size {
                self.len[t][v] = BZ_GREATER_ICOST;
            }
        }

        // Decide how many coding tables to use
        let n_groups: usize = if self.n_mtf < 200 {
            2
        } else if self.n_mtf < 600 {
            3
        } else if self.n_mtf < 1200 {
            4
        } else if self.n_mtf < 2400 {
            5
        } else {
            6
        };

        // Generate an initial set of coding tables
        {
            let mut n_part = n_groups as i32;
            let mut rem_f = self.n_mtf;
            let mut gs: i32 = 0;
            while n_part > 0 {
                let t_freq = rem_f / n_part;
                let mut ge = gs - 1;
                let mut a_freq = 0i32;
                while a_freq < t_freq && ge < alpha_size as i32 - 1 {
                    ge += 1;
                    a_freq += self.mtf_freq[ge as usize];
                }

                if ge > gs
                    && n_part != n_groups as i32
                    && n_part != 1
                    && ((n_groups as i32 - n_part) % 2 == 1)
                {
                    a_freq -= self.mtf_freq[ge as usize];
                    ge -= 1;
                }

                for v in 0..alpha_size {
                    if v as i32 >= gs && v as i32 <= ge {
                        self.len[(n_part - 1) as usize][v] = BZ_LESSER_ICOST;
                    } else {
                        self.len[(n_part - 1) as usize][v] = BZ_GREATER_ICOST;
                    }
                }

                n_part -= 1;
                gs = ge + 1;
                rem_f -= a_freq;
            }
        }

        // Iterate up to BZ_N_ITERS times to improve the tables.
        let mut n_selectors = 0usize;
        for _iter in 0..BZ_N_ITERS {
            for t in 0..n_groups {
                for v in 0..alpha_size {
                    self.rfreq[t][v] = 0;
                }
            }

            n_selectors = 0;
            let mut gs = 0usize;
            loop {
                if gs >= self.n_mtf as usize {
                    break;
                }
                let mut ge = gs + BZ_G_SIZE - 1;
                if ge >= self.n_mtf as usize {
                    ge = self.n_mtf as usize - 1;
                }

                let mut cost = [0u16; BZ_N_GROUPS];
                for i in gs..=ge {
                    let icv = usize::from(self.mtfv[i]);
                    for t in 0..n_groups {
                        cost[t] = cost[t].wrapping_add(u16::from(self.len[t][icv]));
                    }
                }

                let mut bc: i32 = 999_999_999;
                let mut bt: i32 = -1;
                for t in 0..n_groups {
                    if i32::from(cost[t]) < bc {
                        bc = i32::from(cost[t]);
                        bt = t as i32;
                    }
                }
                self.selector[n_selectors] = bt as u8;
                n_selectors += 1;

                for i in gs..=ge {
                    self.rfreq[bt as usize][usize::from(self.mtfv[i])] += 1;
                }

                gs = ge + 1;
            }

            for t in 0..n_groups {
                let (len_t, rfreq_t) = (&mut self.len[t], &self.rfreq[t]);
                hb_make_code_lengths(len_t, rfreq_t, alpha_size, 17);
            }
        }

        // Compute MTF values for the selectors.
        {
            let mut pos = [0u8; BZ_N_GROUPS];
            for (i, p) in pos.iter_mut().enumerate().take(n_groups) {
                *p = i as u8;
            }
            for i in 0..n_selectors {
                let ll_i = self.selector[i];
                let mut j = 0usize;
                let mut tmp = pos[j];
                while ll_i != tmp {
                    j += 1;
                    let tmp2 = tmp;
                    tmp = pos[j];
                    pos[j] = tmp2;
                }
                pos[0] = tmp;
                self.selector_mtf[i] = j as u8;
            }
        }

        // Assign actual codes for the tables.
        for t in 0..n_groups {
            let mut min_len = 32i32;
            let mut max_len = 0i32;
            for i in 0..alpha_size {
                if i32::from(self.len[t][i]) > max_len {
                    max_len = i32::from(self.len[t][i]);
                }
                if i32::from(self.len[t][i]) < min_len {
                    min_len = i32::from(self.len[t][i]);
                }
            }
            let (code_t, len_t) = (&mut self.code[t], &self.len[t]);
            hb_assign_codes(code_t, len_t, min_len, max_len, alpha_size);
        }

        // Transmit the mapping table.
        {
            let mut in_use16 = [false; 16];
            for i in 0..16 {
                in_use16[i] = false;
                for j in 0..16 {
                    if self.in_use[i * 16 + j] {
                        in_use16[i] = true;
                    }
                }
            }

            for &u in in_use16.iter() {
                self.bs_w(1, u32::from(u));
            }
            for i in 0..16 {
                if in_use16[i] {
                    for j in 0..16 {
                        let u = self.in_use[i * 16 + j];
                        self.bs_w(1, u32::from(u));
                    }
                }
            }
        }

        // Now the selectors.
        self.bs_w(3, n_groups as u32);
        self.bs_w(15, n_selectors as u32);
        for i in 0..n_selectors {
            for _ in 0..self.selector_mtf[i] {
                self.bs_w(1, 1);
            }
            self.bs_w(1, 0);
        }

        // Now the coding tables.
        for t in 0..n_groups {
            let mut curr = i32::from(self.len[t][0]);
            self.bs_w(5, curr as u32);
            for i in 0..alpha_size {
                while curr < i32::from(self.len[t][i]) {
                    self.bs_w(2, 2);
                    curr += 1;
                }
                while curr > i32::from(self.len[t][i]) {
                    self.bs_w(2, 3);
                    curr -= 1;
                }
                self.bs_w(1, 0);
            }
        }

        // And finally, the block data proper
        let mut sel_ctr = 0usize;
        let mut gs = 0usize;
        loop {
            if gs >= self.n_mtf as usize {
                break;
            }
            let mut ge = gs + BZ_G_SIZE - 1;
            if ge >= self.n_mtf as usize {
                ge = self.n_mtf as usize - 1;
            }
            let sel = usize::from(self.selector[sel_ctr]);
            for i in gs..=ge {
                let sym = usize::from(self.mtfv[i]);
                let l = i32::from(self.len[sel][sym]);
                let c = self.code[sel][sym] as u32;
                self.bs_w(l, c);
            }
            gs = ge + 1;
            sel_ctr += 1;
        }
    }

    /// C: compress.c:589 `BZ2_compressBlock`.
    pub fn compress_block(&mut self, is_last_block: bool) {
        if self.nblock > 0 {
            self.block_crc = !self.block_crc;
            self.combined_crc = (self.combined_crc << 1) | (self.combined_crc >> 31);
            self.combined_crc ^= self.block_crc;
            if self.block_no > 1 {
                self.zbits.clear();
            }

            self.orig_ptr = block_sort(
                &mut self.ptr,
                &mut self.block,
                &mut self.ftab,
                &mut self.scratch,
                self.nblock,
                self.work_factor,
            );
        }

        // If this is the first block, create the stream header.
        if self.block_no == 1 {
            self.bs_live = 0;
            self.bs_buff = 0;
            self.bs_put_uchar(BZ_HDR_B);
            self.bs_put_uchar(BZ_HDR_Z);
            self.bs_put_uchar(BZ_HDR_H);
            self.bs_put_uchar(BZ_HDR_0 + self.block_size_100k as u8);
        }

        if self.nblock > 0 {
            self.bs_put_uchar(0x31);
            self.bs_put_uchar(0x41);
            self.bs_put_uchar(0x59);
            self.bs_put_uchar(0x26);
            self.bs_put_uchar(0x53);
            self.bs_put_uchar(0x59);

            self.bs_put_uint32(self.block_crc);

            // The randomised bit: always "no".
            self.bs_w(1, 0);

            self.bs_w(24, self.orig_ptr as u32);

            self.generate_mtf_values();
            self.send_mtf_values();
        }

        // If this is the last block, add the stream trailer.
        if is_last_block {
            self.bs_put_uchar(0x17);
            self.bs_put_uchar(0x72);
            self.bs_put_uchar(0x45);
            self.bs_put_uchar(0x38);
            self.bs_put_uchar(0x50);
            self.bs_put_uchar(0x90);
            self.bs_put_uint32(self.combined_crc);
            self.bs_finish_write();
        }
    }
}
