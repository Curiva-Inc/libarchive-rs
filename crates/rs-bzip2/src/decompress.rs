//! Decompression (C: bzip2-1.0.8/decompress.c plus the decompression half of
//! bzlib.c).  The C resumable `switch`/`goto` state machine is kept as an
//! explicit state machine: `state` is exactly the C `s->state` label and all
//! of the C "save area" scalars live directly in the struct.

use crate::crctable::BZ2_CRC32_TABLE;
use crate::huffman::hb_create_decode_tables;
use crate::randtable::BZ2_R_NUMS;
use crate::{
    BZ_DATA_ERROR, BZ_DATA_ERROR_MAGIC, BZ_G_SIZE, BZ_HDR_0, BZ_HDR_B, BZ_HDR_H, BZ_HDR_Z,
    BZ_MAX_ALPHA_SIZE, BZ_MAX_SELECTORS, BZ_MEM_ERROR, BZ_N_GROUPS, BZ_OK, BZ_RUNA, BZ_RUNB,
    BZ_SEQUENCE_ERROR, BZ_STREAM_END,
};

pub(crate) const BZ_X_IDLE: i32 = 1;
pub(crate) const BZ_X_OUTPUT: i32 = 2;
pub(crate) const BZ_X_MAGIC_1: i32 = 10;
const BZ_X_MAGIC_2: i32 = 11;
const BZ_X_MAGIC_3: i32 = 12;
const BZ_X_MAGIC_4: i32 = 13;
const BZ_X_BLKHDR_1: i32 = 14;
const BZ_X_BLKHDR_2: i32 = 15;
const BZ_X_BLKHDR_3: i32 = 16;
const BZ_X_BLKHDR_4: i32 = 17;
const BZ_X_BLKHDR_5: i32 = 18;
const BZ_X_BLKHDR_6: i32 = 19;
const BZ_X_BCRC_1: i32 = 20;
const BZ_X_BCRC_2: i32 = 21;
const BZ_X_BCRC_3: i32 = 22;
const BZ_X_BCRC_4: i32 = 23;
const BZ_X_RANDBIT: i32 = 24;
const BZ_X_ORIGPTR_1: i32 = 25;
const BZ_X_ORIGPTR_2: i32 = 26;
const BZ_X_ORIGPTR_3: i32 = 27;
const BZ_X_MAPPING_1: i32 = 28;
const BZ_X_MAPPING_2: i32 = 29;
const BZ_X_SELECTOR_1: i32 = 30;
const BZ_X_SELECTOR_2: i32 = 31;
const BZ_X_SELECTOR_3: i32 = 32;
const BZ_X_CODING_1: i32 = 33;
const BZ_X_CODING_2: i32 = 34;
const BZ_X_CODING_3: i32 = 35;
const BZ_X_MTF_1: i32 = 36;
const BZ_X_MTF_2: i32 = 37;
const BZ_X_MTF_3: i32 = 38;
const BZ_X_MTF_4: i32 = 39;
const BZ_X_MTF_5: i32 = 40;
const BZ_X_MTF_6: i32 = 41;
const BZ_X_ENDHDR_2: i32 = 42;
const BZ_X_ENDHDR_3: i32 = 43;
const BZ_X_ENDHDR_4: i32 = 44;
const BZ_X_ENDHDR_5: i32 = 45;
const BZ_X_ENDHDR_6: i32 = 46;
const BZ_X_CCRC_1: i32 = 47;
const BZ_X_CCRC_2: i32 = 48;
const BZ_X_CCRC_3: i32 = 49;
const BZ_X_CCRC_4: i32 = 50;

const MTFA_SIZE: usize = 4096;
const MTFL_SIZE: i32 = 16;

/// Caller-visible I/O window for one `decompress` call (the C `bz_stream`
/// `next_in/avail_in/next_out/avail_out`).
pub(crate) struct DIo<'a> {
    pub inp: &'a [u8],
    pub in_pos: usize,
    pub out: &'a mut [u8],
    pub out_pos: usize,
}

impl DIo<'_> {
    #[inline]
    fn avail_out(&self) -> usize {
        self.out.len() - self.out_pos
    }
}

/// Outcome of a step inside the resumable machine.
enum Flow {
    /// Keep running the state machine (`state` has been updated).
    Continue,
    /// Leave `BZ2_decompress` with this return value.
    Return(i32),
}

#[inline]
fn update_crc(crc: u32, ch: u8) -> u32 {
    (crc << 8) ^ BZ2_CRC32_TABLE[((crc >> 24) ^ u32::from(ch)) as usize]
}

/// Decoder state ("DState").
pub(crate) struct DState {
    pub state: i32,

    // final run-length decoding
    state_out_ch: u8,
    state_out_len: i32,
    block_randomised: bool,
    r_n_to_go: i32,
    r_t_pos: i32,

    bs_buff: u32,
    bs_live: i32,

    block_size_100k: i32,
    small_decompress: bool,
    curr_block_no: i32,
    #[allow(dead_code)]
    verbosity: i32,

    orig_ptr: i32,
    t_pos: u32,
    k0: i32,
    unzftab: [i32; 256],
    nblock_used: i32,
    cftab: [i32; 257],
    cftab_copy: [i32; 257],

    tt: Vec<u32>,
    ll16: Vec<u16>,
    ll4: Vec<u8>,

    stored_block_crc: u32,
    stored_combined_crc: u32,
    calculated_block_crc: u32,
    calculated_combined_crc: u32,

    n_in_use: i32,
    in_use: [bool; 256],
    in_use16: [bool; 16],
    seq_to_unseq: [u8; 256],

    mtfa: [u8; MTFA_SIZE],
    mtfbase: [i32; 256 / MTFL_SIZE as usize],
    selector: Vec<u8>,
    selector_mtf: Vec<u8>,
    len: [[u8; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
    limit: [[i32; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
    base: [[i32; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
    perm: [[i32; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
    min_lens: [i32; BZ_N_GROUPS],

    // the C "save area"
    i: i32,
    j: i32,
    t: i32,
    alpha_size: i32,
    n_groups: i32,
    n_selectors: i32,
    eob: i32,
    group_no: i32,
    group_pos: i32,
    next_sym: i32,
    nblock_max: i32,
    nblock: i32,
    es: i32,
    n: i32,
    curr: i32,
    zn: i32,
    zvec: i32,
    g_sel: i32,
    g_minlen: i32,

    pub total_in: u64,
    pub total_out: u64,
}

impl DState {
    /// C: bzlib.c:1054 `BZ2_bzDecompressInit` (state part).  Parameters already validated.
    pub fn new(verbosity: i32, small: bool) -> Box<DState> {
        Box::new(DState {
            state: BZ_X_MAGIC_1,
            state_out_ch: 0,
            state_out_len: 0,
            block_randomised: false,
            r_n_to_go: 0,
            r_t_pos: 0,
            bs_buff: 0,
            bs_live: 0,
            block_size_100k: 0,
            small_decompress: small,
            curr_block_no: 0,
            verbosity,
            orig_ptr: 0,
            t_pos: 0,
            k0: 0,
            unzftab: [0; 256],
            nblock_used: 0,
            cftab: [0; 257],
            cftab_copy: [0; 257],
            tt: Vec::new(),
            ll16: Vec::new(),
            ll4: Vec::new(),
            stored_block_crc: 0,
            stored_combined_crc: 0,
            calculated_block_crc: 0,
            calculated_combined_crc: 0,
            n_in_use: 0,
            in_use: [false; 256],
            in_use16: [false; 16],
            seq_to_unseq: [0; 256],
            mtfa: [0; MTFA_SIZE],
            mtfbase: [0; 16],
            selector: vec![0; BZ_MAX_SELECTORS],
            selector_mtf: vec![0; BZ_MAX_SELECTORS],
            len: [[0; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
            limit: [[0; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
            base: [[0; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
            perm: [[0; BZ_MAX_ALPHA_SIZE]; BZ_N_GROUPS],
            min_lens: [0; BZ_N_GROUPS],
            i: 0,
            j: 0,
            t: 0,
            alpha_size: 0,
            n_groups: 0,
            n_selectors: 0,
            eob: 0,
            group_no: 0,
            group_pos: 0,
            next_sym: 0,
            nblock_max: 0,
            nblock: 0,
            es: 0,
            n: 0,
            curr: 0,
            zn: 0,
            zvec: 0,
            g_sel: 0,
            g_minlen: 0,
            total_in: 0,
            total_out: 0,
        })
    }

    // -----------------------------------------------------------------
    // BZ_RAND helpers
    // -----------------------------------------------------------------

    #[inline]
    fn rand_mask(&self) -> i32 {
        i32::from(self.r_n_to_go == 1)
    }

    #[inline]
    fn rand_upd_mask(&mut self) {
        if self.r_n_to_go == 0 {
            self.r_n_to_go = BZ2_R_NUMS[self.r_t_pos as usize];
            self.r_t_pos += 1;
            if self.r_t_pos == 512 {
                self.r_t_pos = 0;
            }
        }
        self.r_n_to_go -= 1;
    }

    // -----------------------------------------------------------------
    // Small-mode LL accessors
    // -----------------------------------------------------------------

    #[inline]
    fn get_ll4(&self, i: u32) -> u32 {
        (u32::from(self.ll4[(i >> 1) as usize]) >> ((i << 2) & 0x4)) & 0xF
    }

    #[inline]
    fn set_ll4(&mut self, i: u32, n: u32) {
        let b = &mut self.ll4[(i >> 1) as usize];
        if i & 1 == 0 {
            *b = (*b & 0xf0) | (n as u8);
        } else {
            *b = (*b & 0x0f) | ((n << 4) as u8);
        }
    }

    #[inline]
    fn get_ll(&self, i: u32) -> u32 {
        u32::from(self.ll16[i as usize]) | (self.get_ll4(i) << 16)
    }

    #[inline]
    fn set_ll(&mut self, i: u32, n: u32) {
        self.ll16[i as usize] = (n & 0x0000_ffff) as u16;
        self.set_ll4(i, n >> 16);
    }

    /// C: bzlib.c:`BZ2_indexIntoF`.
    fn index_into_f(indx: i32, cftab: &[i32; 257]) -> i32 {
        let mut nb = 0i32;
        let mut na = 256i32;
        loop {
            let mid = (nb + na) >> 1;
            if indx >= cftab[mid as usize] {
                nb = mid;
            } else {
                na = mid;
            }
            if na - nb == 1 {
                break;
            }
        }
        nb
    }

    // -----------------------------------------------------------------
    // Run-length decoding of the output (C: bzlib.c unRLE_obuf_to_output_*)
    // -----------------------------------------------------------------

    /// C: bzlib.c:`unRLE_obuf_to_output_FAST`.  Returns true iff data corruption is discovered.
    fn unrle_obuf_to_output_fast(&mut self, io: &mut DIo) -> bool {
        macro_rules! get_fast {
            ($self:ident) => {{
                if $self.t_pos >= 100_000u32.wrapping_mul($self.block_size_100k as u32) {
                    return true;
                }
                $self.t_pos = $self.tt[$self.t_pos as usize];
                let c = ($self.t_pos & 0xff) as u8;
                $self.t_pos >>= 8;
                c
            }};
        }

        if self.block_randomised {
            loop {
                // try to finish existing run
                loop {
                    if io.avail_out() == 0 {
                        return false;
                    }
                    if self.state_out_len == 0 {
                        break;
                    }
                    io.out[io.out_pos] = self.state_out_ch;
                    self.calculated_block_crc =
                        update_crc(self.calculated_block_crc, self.state_out_ch);
                    self.state_out_len -= 1;
                    io.out_pos += 1;
                    self.total_out += 1;
                }

                // can a new run be started?
                if self.nblock_used == self.nblock + 1 {
                    return false;
                }
                // Only caused by corrupt data stream?
                if self.nblock_used > self.nblock + 1 {
                    return true;
                }

                self.state_out_len = 1;
                self.state_out_ch = self.k0 as u8;
                let mut k1 = get_fast!(self);
                self.rand_upd_mask();
                k1 ^= self.rand_mask() as u8;
                self.nblock_used += 1;
                if self.nblock_used == self.nblock + 1 {
                    continue;
                }
                if i32::from(k1) != self.k0 {
                    self.k0 = i32::from(k1);
                    continue;
                }

                self.state_out_len = 2;
                let mut k1 = get_fast!(self);
                self.rand_upd_mask();
                k1 ^= self.rand_mask() as u8;
                self.nblock_used += 1;
                if self.nblock_used == self.nblock + 1 {
                    continue;
                }
                if i32::from(k1) != self.k0 {
                    self.k0 = i32::from(k1);
                    continue;
                }

                self.state_out_len = 3;
                let mut k1 = get_fast!(self);
                self.rand_upd_mask();
                k1 ^= self.rand_mask() as u8;
                self.nblock_used += 1;
                if self.nblock_used == self.nblock + 1 {
                    continue;
                }
                if i32::from(k1) != self.k0 {
                    self.k0 = i32::from(k1);
                    continue;
                }

                let mut k1 = get_fast!(self);
                self.rand_upd_mask();
                k1 ^= self.rand_mask() as u8;
                self.nblock_used += 1;
                self.state_out_len = i32::from(k1) + 4;
                self.k0 = i32::from(get_fast!(self));
                self.rand_upd_mask();
                self.k0 ^= self.rand_mask();
                self.nblock_used += 1;
            }
        } else {
            // restore
            let mut c_calculated_block_crc = self.calculated_block_crc;
            let mut c_state_out_ch = self.state_out_ch;
            let mut c_state_out_len = self.state_out_len;
            let mut c_nblock_used = self.nblock_used;
            let mut c_k0 = self.k0;
            let mut c_t_pos = self.t_pos;
            let mut cs_next_out = io.out_pos;
            let mut cs_avail_out = io.avail_out();
            let ro_block_size_100k = self.block_size_100k;

            let avail_out_init = cs_avail_out;
            let s_save_nblock_pp = self.nblock + 1;

            macro_rules! get_fast_c {
                () => {{
                    if c_t_pos >= 100_000u32.wrapping_mul(ro_block_size_100k as u32) {
                        // C: `return True` without saving the local copies.
                        return true;
                    }
                    c_t_pos = self.tt[c_t_pos as usize];
                    let c = (c_t_pos & 0xff) as u8;
                    c_t_pos >>= 8;
                    c
                }};
            }

            // The C body jumps into the middle of its "finish existing run"
            // block (`goto s_state_out_len_eq_one`); `goto_eq_one` re-enters it.
            let mut goto_eq_one = false;
            'outer: loop {
                if goto_eq_one || c_state_out_len > 0 {
                    if !goto_eq_one {
                        loop {
                            if cs_avail_out == 0 {
                                break 'outer;
                            }
                            if c_state_out_len == 1 {
                                break;
                            }
                            io.out[cs_next_out] = c_state_out_ch;
                            c_calculated_block_crc =
                                update_crc(c_calculated_block_crc, c_state_out_ch);
                            c_state_out_len -= 1;
                            cs_next_out += 1;
                            cs_avail_out -= 1;
                        }
                    }
                    goto_eq_one = false;
                    // s_state_out_len_eq_one:
                    if cs_avail_out == 0 {
                        c_state_out_len = 1;
                        break 'outer;
                    }
                    io.out[cs_next_out] = c_state_out_ch;
                    c_calculated_block_crc = update_crc(c_calculated_block_crc, c_state_out_ch);
                    cs_next_out += 1;
                    cs_avail_out -= 1;
                }

                // Only caused by corrupt data stream?
                if c_nblock_used > s_save_nblock_pp {
                    return true;
                }

                // can a new run be started?
                if c_nblock_used == s_save_nblock_pp {
                    c_state_out_len = 0;
                    break 'outer;
                }

                c_state_out_ch = c_k0 as u8;
                let k1 = get_fast_c!();
                c_nblock_used += 1;
                if i32::from(k1) != c_k0 {
                    c_k0 = i32::from(k1);
                    goto_eq_one = true;
                    continue;
                }
                if c_nblock_used == s_save_nblock_pp {
                    goto_eq_one = true;
                    continue;
                }

                c_state_out_len = 2;
                let k1 = get_fast_c!();
                c_nblock_used += 1;
                if c_nblock_used == s_save_nblock_pp {
                    continue;
                }
                if i32::from(k1) != c_k0 {
                    c_k0 = i32::from(k1);
                    continue;
                }

                c_state_out_len = 3;
                let k1 = get_fast_c!();
                c_nblock_used += 1;
                if c_nblock_used == s_save_nblock_pp {
                    continue;
                }
                if i32::from(k1) != c_k0 {
                    c_k0 = i32::from(k1);
                    continue;
                }

                let k1 = get_fast_c!();
                c_nblock_used += 1;
                c_state_out_len = i32::from(k1) + 4;
                c_k0 = i32::from(get_fast_c!());
                c_nblock_used += 1;
            }

            // return_notr:
            self.total_out += (avail_out_init - cs_avail_out) as u64;

            // save
            self.calculated_block_crc = c_calculated_block_crc;
            self.state_out_ch = c_state_out_ch;
            self.state_out_len = c_state_out_len;
            self.nblock_used = c_nblock_used;
            self.k0 = c_k0;
            self.t_pos = c_t_pos;
            io.out_pos = cs_next_out;
        }

        false
    }

    /// C: bzlib.c:`unRLE_obuf_to_output_SMALL`.  Returns true iff data corruption is discovered.
    fn unrle_obuf_to_output_small(&mut self, io: &mut DIo) -> bool {
        macro_rules! get_small {
            ($self:ident) => {{
                if $self.t_pos >= 100_000u32.wrapping_mul($self.block_size_100k as u32) {
                    return true;
                }
                let c = Self::index_into_f($self.t_pos as i32, &$self.cftab) as u8;
                $self.t_pos = $self.get_ll($self.t_pos);
                c
            }};
        }

        if self.block_randomised {
            loop {
                loop {
                    if io.avail_out() == 0 {
                        return false;
                    }
                    if self.state_out_len == 0 {
                        break;
                    }
                    io.out[io.out_pos] = self.state_out_ch;
                    self.calculated_block_crc =
                        update_crc(self.calculated_block_crc, self.state_out_ch);
                    self.state_out_len -= 1;
                    io.out_pos += 1;
                    self.total_out += 1;
                }

                if self.nblock_used == self.nblock + 1 {
                    return false;
                }
                if self.nblock_used > self.nblock + 1 {
                    return true;
                }

                self.state_out_len = 1;
                self.state_out_ch = self.k0 as u8;
                let mut k1 = get_small!(self);
                self.rand_upd_mask();
                k1 ^= self.rand_mask() as u8;
                self.nblock_used += 1;
                if self.nblock_used == self.nblock + 1 {
                    continue;
                }
                if i32::from(k1) != self.k0 {
                    self.k0 = i32::from(k1);
                    continue;
                }

                self.state_out_len = 2;
                let mut k1 = get_small!(self);
                self.rand_upd_mask();
                k1 ^= self.rand_mask() as u8;
                self.nblock_used += 1;
                if self.nblock_used == self.nblock + 1 {
                    continue;
                }
                if i32::from(k1) != self.k0 {
                    self.k0 = i32::from(k1);
                    continue;
                }

                self.state_out_len = 3;
                let mut k1 = get_small!(self);
                self.rand_upd_mask();
                k1 ^= self.rand_mask() as u8;
                self.nblock_used += 1;
                if self.nblock_used == self.nblock + 1 {
                    continue;
                }
                if i32::from(k1) != self.k0 {
                    self.k0 = i32::from(k1);
                    continue;
                }

                let mut k1 = get_small!(self);
                self.rand_upd_mask();
                k1 ^= self.rand_mask() as u8;
                self.nblock_used += 1;
                self.state_out_len = i32::from(k1) + 4;
                self.k0 = i32::from(get_small!(self));
                self.rand_upd_mask();
                self.k0 ^= self.rand_mask();
                self.nblock_used += 1;
            }
        } else {
            loop {
                loop {
                    if io.avail_out() == 0 {
                        return false;
                    }
                    if self.state_out_len == 0 {
                        break;
                    }
                    io.out[io.out_pos] = self.state_out_ch;
                    self.calculated_block_crc =
                        update_crc(self.calculated_block_crc, self.state_out_ch);
                    self.state_out_len -= 1;
                    io.out_pos += 1;
                    self.total_out += 1;
                }

                if self.nblock_used == self.nblock + 1 {
                    return false;
                }
                if self.nblock_used > self.nblock + 1 {
                    return true;
                }

                self.state_out_len = 1;
                self.state_out_ch = self.k0 as u8;
                let k1 = get_small!(self);
                self.nblock_used += 1;
                if self.nblock_used == self.nblock + 1 {
                    continue;
                }
                if i32::from(k1) != self.k0 {
                    self.k0 = i32::from(k1);
                    continue;
                }

                self.state_out_len = 2;
                let k1 = get_small!(self);
                self.nblock_used += 1;
                if self.nblock_used == self.nblock + 1 {
                    continue;
                }
                if i32::from(k1) != self.k0 {
                    self.k0 = i32::from(k1);
                    continue;
                }

                self.state_out_len = 3;
                let k1 = get_small!(self);
                self.nblock_used += 1;
                if self.nblock_used == self.nblock + 1 {
                    continue;
                }
                if i32::from(k1) != self.k0 {
                    self.k0 = i32::from(k1);
                    continue;
                }

                let k1 = get_small!(self);
                self.nblock_used += 1;
                self.state_out_len = i32::from(k1) + 4;
                self.k0 = i32::from(get_small!(self));
                self.nblock_used += 1;
            }
        }
    }

    // -----------------------------------------------------------------
    // BZ2_bzDecompress
    // -----------------------------------------------------------------

    /// C: bzlib.c `BZ2_bzDecompress`.
    pub fn bz_decompress(&mut self, io: &mut DIo) -> i32 {
        loop {
            if self.state == BZ_X_IDLE {
                return BZ_SEQUENCE_ERROR;
            }
            if self.state == BZ_X_OUTPUT {
                let corrupt = if self.small_decompress {
                    self.unrle_obuf_to_output_small(io)
                } else {
                    self.unrle_obuf_to_output_fast(io)
                };
                if corrupt {
                    return BZ_DATA_ERROR;
                }
                if self.nblock_used == self.nblock + 1 && self.state_out_len == 0 {
                    self.calculated_block_crc = !self.calculated_block_crc;
                    if self.calculated_block_crc != self.stored_block_crc {
                        return BZ_DATA_ERROR;
                    }
                    self.calculated_combined_crc =
                        (self.calculated_combined_crc << 1) | (self.calculated_combined_crc >> 31);
                    self.calculated_combined_crc ^= self.calculated_block_crc;
                    self.state = BZ_X_BLKHDR_1;
                } else {
                    return BZ_OK;
                }
            }

            if self.state >= BZ_X_MAGIC_1 {
                let r = self.decompress(io);
                if r == BZ_STREAM_END {
                    if self.calculated_combined_crc != self.stored_combined_crc {
                        return BZ_DATA_ERROR;
                    }
                    return r;
                }
                if self.state != BZ_X_OUTPUT {
                    return r;
                }
            }
        }
    }

    // -----------------------------------------------------------------
    // BZ2_decompress (decompress.c)
    // -----------------------------------------------------------------

    /// GET_BITS: returns `None` when more input is needed (C: `RETURN(BZ_OK)`).
    #[inline]
    fn get_bits(&mut self, io: &mut DIo, n: i32) -> Option<u32> {
        loop {
            if self.bs_live >= n {
                let v = (self.bs_buff >> (self.bs_live - n) as u32) & ((1u32 << n as u32) - 1);
                self.bs_live -= n;
                return Some(v);
            }
            if io.in_pos >= io.inp.len() {
                return None;
            }
            self.bs_buff = (self.bs_buff << 8) | u32::from(io.inp[io.in_pos]);
            self.bs_live += 8;
            io.in_pos += 1;
            self.total_in += 1;
        }
    }

    /// First half of `GET_MTF_VAL`: group switching, then arm the first bit fetch.
    fn mtf_enter(&mut self, label1: i32) -> Flow {
        if self.group_pos == 0 {
            self.group_no += 1;
            if self.group_no >= self.n_selectors {
                return Flow::Return(BZ_DATA_ERROR);
            }
            self.group_pos = BZ_G_SIZE as i32;
            self.g_sel = i32::from(self.selector[self.group_no as usize]);
            self.g_minlen = self.min_lens[self.g_sel as usize];
        }
        self.group_pos -= 1;
        self.zn = self.g_minlen;
        self.state = label1;
        Flow::Continue
    }

    /// Loop test of `GET_MTF_VAL`.  `Ok(Some(sym))` = symbol decoded,
    /// `Ok(None)` = another bit is needed (state set to `label2`).
    fn mtf_check(&mut self, label2: i32) -> Result<Option<i32>, i32> {
        if self.zn > 20 {
            return Err(BZ_DATA_ERROR);
        }
        let g = self.g_sel as usize;
        if self.zvec <= self.limit[g][self.zn as usize] {
            let idx = self.zvec.wrapping_sub(self.base[g][self.zn as usize]);
            if !(0..BZ_MAX_ALPHA_SIZE as i32).contains(&idx) {
                return Err(BZ_DATA_ERROR);
            }
            return Ok(Some(self.perm[g][idx as usize]));
        }
        self.zn += 1;
        self.state = label2;
        Ok(None)
    }

    /// Top of the C `while (True)` MTF loop, with `next_sym` just obtained.
    fn mtf_top(&mut self) -> Flow {
        if self.next_sym == self.eob {
            return self.finish_block();
        }
        if self.next_sym == i32::from(BZ_RUNA) || self.next_sym == i32::from(BZ_RUNB) {
            self.es = -1;
            self.n = 1;
            return self.run_step();
        }

        // normal symbol
        if self.nblock >= self.nblock_max {
            return Flow::Return(BZ_DATA_ERROR);
        }
        let nn0 = (self.next_sym - 1) as u32;
        if nn0 >= 256 {
            // DEVIATION: the C reads out of bounds here (only reachable through
            // uninitialised `perm` entries); report corrupt data instead.
            return Flow::Return(BZ_DATA_ERROR);
        }
        let mut nn = nn0 as usize;
        let uc: u8;
        if nn < MTFL_SIZE as usize {
            // avoid general-case expense
            let pp = self.mtfbase[0] as usize;
            uc = self.mtfa[pp + nn];
            while nn > 3 {
                let z = pp + nn;
                self.mtfa[z] = self.mtfa[z - 1];
                self.mtfa[z - 1] = self.mtfa[z - 2];
                self.mtfa[z - 2] = self.mtfa[z - 3];
                self.mtfa[z - 3] = self.mtfa[z - 4];
                nn -= 4;
            }
            while nn > 0 {
                self.mtfa[pp + nn] = self.mtfa[pp + nn - 1];
                nn -= 1;
            }
            self.mtfa[pp] = uc;
        } else {
            // general case
            let mut lno = nn / MTFL_SIZE as usize;
            let off = nn % MTFL_SIZE as usize;
            let mut pp = self.mtfbase[lno] as usize + off;
            uc = self.mtfa[pp];
            while pp > self.mtfbase[lno] as usize {
                self.mtfa[pp] = self.mtfa[pp - 1];
                pp -= 1;
            }
            self.mtfbase[lno] += 1;
            while lno > 0 {
                self.mtfbase[lno] -= 1;
                self.mtfa[self.mtfbase[lno] as usize] =
                    self.mtfa[self.mtfbase[lno - 1] as usize + MTFL_SIZE as usize - 1];
                lno -= 1;
            }
            self.mtfbase[0] -= 1;
            self.mtfa[self.mtfbase[0] as usize] = uc;
            if self.mtfbase[0] == 0 {
                let mut kk = MTFA_SIZE as i32 - 1;
                for ii in (0..(256 / MTFL_SIZE)).rev() {
                    for jj in (0..MTFL_SIZE).rev() {
                        self.mtfa[kk as usize] =
                            self.mtfa[(self.mtfbase[ii as usize] + jj) as usize];
                        kk -= 1;
                    }
                    self.mtfbase[ii as usize] = kk + 1;
                }
            }
        }

        let sym = self.seq_to_unseq[usize::from(uc)];
        self.unzftab[usize::from(sym)] += 1;
        if self.small_decompress {
            self.ll16[self.nblock as usize] = u16::from(sym);
        } else {
            self.tt[self.nblock as usize] = u32::from(sym);
        }
        self.nblock += 1;

        self.mtf_enter(BZ_X_MTF_5)
    }

    /// Body of the C `do { ... } while (RUNA/RUNB)` loop, minus the loop test.
    fn run_step(&mut self) -> Flow {
        if self.n >= 2 * 1024 * 1024 {
            return Flow::Return(BZ_DATA_ERROR);
        }
        if self.next_sym == i32::from(BZ_RUNA) {
            self.es += self.n;
        } else if self.next_sym == i32::from(BZ_RUNB) {
            self.es += 2 * self.n;
        }
        self.n = self.n.wrapping_mul(2);
        self.mtf_enter(BZ_X_MTF_3)
    }

    /// After the run-length loop: expand the run into the block.
    fn end_run(&mut self) -> Flow {
        self.es += 1;
        let uc = self.seq_to_unseq[usize::from(self.mtfa[self.mtfbase[0] as usize])];
        self.unzftab[usize::from(uc)] += self.es;

        if self.small_decompress {
            while self.es > 0 {
                if self.nblock >= self.nblock_max {
                    return Flow::Return(BZ_DATA_ERROR);
                }
                self.ll16[self.nblock as usize] = u16::from(uc);
                self.nblock += 1;
                self.es -= 1;
            }
        } else {
            while self.es > 0 {
                if self.nblock >= self.nblock_max {
                    return Flow::Return(BZ_DATA_ERROR);
                }
                self.tt[self.nblock as usize] = u32::from(uc);
                self.nblock += 1;
                self.es -= 1;
            }
        }
        self.mtf_top()
    }

    /// Everything after the EOB symbol up to `RETURN(BZ_OK)` with state OUTPUT.
    fn finish_block(&mut self) -> Flow {
        let nblock = self.nblock;

        if self.orig_ptr < 0 || self.orig_ptr >= nblock {
            return Flow::Return(BZ_DATA_ERROR);
        }

        // Check: unzftab entries in range.
        for i in 0..=255usize {
            if self.unzftab[i] < 0 || self.unzftab[i] > nblock {
                return Flow::Return(BZ_DATA_ERROR);
            }
        }
        // Actually generate cftab.
        self.cftab[0] = 0;
        for i in 1..=256usize {
            self.cftab[i] = self.unzftab[i - 1];
        }
        for i in 1..=256usize {
            self.cftab[i] += self.cftab[i - 1];
        }
        // Check: cftab entries in range.
        for i in 0..=256usize {
            if self.cftab[i] < 0 || self.cftab[i] > nblock {
                return Flow::Return(BZ_DATA_ERROR);
            }
        }
        // Check: cftab entries non-descending.
        for i in 1..=256usize {
            if self.cftab[i - 1] > self.cftab[i] {
                return Flow::Return(BZ_DATA_ERROR);
            }
        }

        self.state_out_len = 0;
        self.state_out_ch = 0;
        self.calculated_block_crc = 0xffff_ffff;
        self.state = BZ_X_OUTPUT;

        if self.small_decompress {
            // Make a copy of cftab, used in generation of T
            self.cftab_copy = self.cftab;

            // compute the T vector
            for i in 0..nblock as u32 {
                let uc = (self.ll16[i as usize] & 0xff) as usize;
                let v = self.cftab_copy[uc] as u32;
                self.set_ll(i, v);
                self.cftab_copy[uc] += 1;
            }

            // Compute T^(-1) by pointer reversal on T
            let mut i = self.orig_ptr as u32;
            let mut j = self.get_ll(i);
            loop {
                let tmp = self.get_ll(j);
                self.set_ll(j, i);
                i = j;
                j = tmp;
                if i == self.orig_ptr as u32 {
                    break;
                }
            }

            self.t_pos = self.orig_ptr as u32;
            self.nblock_used = 0;
            if self.block_randomised {
                self.r_n_to_go = 0;
                self.r_t_pos = 0;
                if self.t_pos >= 100_000u32.wrapping_mul(self.block_size_100k as u32) {
                    return Flow::Return(1);
                }
                self.k0 = Self::index_into_f(self.t_pos as i32, &self.cftab);
                self.t_pos = self.get_ll(self.t_pos);
                self.nblock_used += 1;
                self.rand_upd_mask();
                self.k0 ^= self.rand_mask();
            } else {
                if self.t_pos >= 100_000u32.wrapping_mul(self.block_size_100k as u32) {
                    return Flow::Return(1);
                }
                self.k0 = Self::index_into_f(self.t_pos as i32, &self.cftab);
                self.t_pos = self.get_ll(self.t_pos);
                self.nblock_used += 1;
            }
        } else {
            // compute the T^(-1) vector
            for i in 0..nblock as usize {
                let uc = (self.tt[i] & 0xff) as usize;
                let idx = self.cftab[uc] as usize;
                self.tt[idx] |= (i as u32) << 8;
                self.cftab[uc] += 1;
            }

            self.t_pos = self.tt[self.orig_ptr as usize] >> 8;
            self.nblock_used = 0;
            if self.block_randomised {
                self.r_n_to_go = 0;
                self.r_t_pos = 0;
                if self.t_pos >= 100_000u32.wrapping_mul(self.block_size_100k as u32) {
                    return Flow::Return(1);
                }
                self.t_pos = self.tt[self.t_pos as usize];
                self.k0 = (self.t_pos & 0xff) as i32;
                self.t_pos >>= 8;
                self.nblock_used += 1;
                self.rand_upd_mask();
                self.k0 ^= self.rand_mask();
            } else {
                if self.t_pos >= 100_000u32.wrapping_mul(self.block_size_100k as u32) {
                    return Flow::Return(1);
                }
                self.t_pos = self.tt[self.t_pos as usize];
                self.k0 = (self.t_pos & 0xff) as i32;
                self.t_pos >>= 8;
                self.nblock_used += 1;
            }
        }

        Flow::Return(BZ_OK)
    }

    /// C: decompress.c:`BZ2_decompress`.
    pub fn decompress(&mut self, io: &mut DIo) -> i32 {
        if self.state == BZ_X_MAGIC_1 {
            // initialise the save area
            self.i = 0;
            self.j = 0;
            self.t = 0;
            self.alpha_size = 0;
            self.n_groups = 0;
            self.n_selectors = 0;
            self.eob = 0;
            self.group_no = 0;
            self.group_pos = 0;
            self.next_sym = 0;
            self.nblock_max = 0;
            self.nblock = 0;
            self.es = 0;
            self.n = 0;
            self.curr = 0;
            self.zn = 0;
            self.zvec = 0;
            self.g_sel = 0;
            self.g_minlen = 0;
        }

        macro_rules! need {
            ($n:expr) => {
                match self.get_bits(io, $n) {
                    Some(v) => v,
                    None => return BZ_OK,
                }
            };
        }
        macro_rules! ret_err {
            ($e:expr) => {
                return $e
            };
        }
        macro_rules! flow {
            ($f:expr) => {
                match $f {
                    Flow::Continue => {}
                    Flow::Return(r) => return r,
                }
            };
        }

        loop {
            match self.state {
                BZ_X_MAGIC_1 => {
                    let uc = need!(8);
                    if uc != u32::from(BZ_HDR_B) {
                        ret_err!(BZ_DATA_ERROR_MAGIC);
                    }
                    self.state = BZ_X_MAGIC_2;
                }
                BZ_X_MAGIC_2 => {
                    let uc = need!(8);
                    if uc != u32::from(BZ_HDR_Z) {
                        ret_err!(BZ_DATA_ERROR_MAGIC);
                    }
                    self.state = BZ_X_MAGIC_3;
                }
                BZ_X_MAGIC_3 => {
                    let uc = need!(8);
                    if uc != u32::from(BZ_HDR_H) {
                        ret_err!(BZ_DATA_ERROR_MAGIC);
                    }
                    self.state = BZ_X_MAGIC_4;
                }
                BZ_X_MAGIC_4 => {
                    let v = need!(8) as i32;
                    self.block_size_100k = v;
                    if v < i32::from(BZ_HDR_0) + 1 || v > i32::from(BZ_HDR_0) + 9 {
                        ret_err!(BZ_DATA_ERROR_MAGIC);
                    }
                    self.block_size_100k -= i32::from(BZ_HDR_0);

                    let n = self.block_size_100k as usize * 100_000;
                    if self.small_decompress {
                        if self.ll16.try_reserve_exact(n).is_err()
                            || self.ll4.try_reserve_exact((1 + n) >> 1).is_err()
                        {
                            ret_err!(BZ_MEM_ERROR);
                        }
                        self.ll16.resize(n, 0);
                        self.ll4.resize((1 + n) >> 1, 0);
                    } else {
                        if self.tt.try_reserve_exact(n).is_err() {
                            ret_err!(BZ_MEM_ERROR);
                        }
                        self.tt.resize(n, 0);
                    }
                    self.state = BZ_X_BLKHDR_1;
                }
                BZ_X_BLKHDR_1 => {
                    let uc = need!(8);
                    if uc == 0x17 {
                        self.state = BZ_X_ENDHDR_2;
                        continue;
                    }
                    if uc != 0x31 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.state = BZ_X_BLKHDR_2;
                }
                BZ_X_BLKHDR_2 => {
                    let uc = need!(8);
                    if uc != 0x41 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.state = BZ_X_BLKHDR_3;
                }
                BZ_X_BLKHDR_3 => {
                    let uc = need!(8);
                    if uc != 0x59 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.state = BZ_X_BLKHDR_4;
                }
                BZ_X_BLKHDR_4 => {
                    let uc = need!(8);
                    if uc != 0x26 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.state = BZ_X_BLKHDR_5;
                }
                BZ_X_BLKHDR_5 => {
                    let uc = need!(8);
                    if uc != 0x53 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.state = BZ_X_BLKHDR_6;
                }
                BZ_X_BLKHDR_6 => {
                    let uc = need!(8);
                    if uc != 0x59 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.curr_block_no += 1;
                    self.stored_block_crc = 0;
                    self.state = BZ_X_BCRC_1;
                }
                BZ_X_BCRC_1 | BZ_X_BCRC_2 | BZ_X_BCRC_3 | BZ_X_BCRC_4 => {
                    let uc = need!(8);
                    self.stored_block_crc = (self.stored_block_crc << 8) | uc;
                    self.state = if self.state == BZ_X_BCRC_4 {
                        BZ_X_RANDBIT
                    } else {
                        self.state + 1
                    };
                }
                BZ_X_RANDBIT => {
                    let v = need!(1);
                    self.block_randomised = v != 0;
                    self.orig_ptr = 0;
                    self.state = BZ_X_ORIGPTR_1;
                }
                BZ_X_ORIGPTR_1 | BZ_X_ORIGPTR_2 | BZ_X_ORIGPTR_3 => {
                    let uc = need!(8);
                    self.orig_ptr = (self.orig_ptr << 8) | uc as i32;
                    if self.state == BZ_X_ORIGPTR_3 {
                        if self.orig_ptr < 0 {
                            ret_err!(BZ_DATA_ERROR);
                        }
                        if self.orig_ptr > 10 + 100_000 * self.block_size_100k {
                            ret_err!(BZ_DATA_ERROR);
                        }
                        // Receive the mapping table
                        self.i = 0;
                        self.state = BZ_X_MAPPING_1;
                    } else {
                        self.state += 1;
                    }
                }
                BZ_X_MAPPING_1 => {
                    let uc = need!(1);
                    self.in_use16[self.i as usize] = uc == 1;
                    self.i += 1;
                    if self.i >= 16 {
                        for k in 0..256 {
                            self.in_use[k] = false;
                        }
                        // position the second loop on its first bit
                        self.i = 0;
                        self.j = 0;
                        while self.i < 16 && !self.in_use16[self.i as usize] {
                            self.i += 1;
                        }
                        if self.i < 16 {
                            self.state = BZ_X_MAPPING_2;
                        } else {
                            flow!(self.after_mapping());
                        }
                    }
                }
                BZ_X_MAPPING_2 => {
                    let uc = need!(1);
                    if uc == 1 {
                        self.in_use[(self.i * 16 + self.j) as usize] = true;
                    }
                    self.j += 1;
                    if self.j == 16 {
                        self.j = 0;
                        self.i += 1;
                        while self.i < 16 && !self.in_use16[self.i as usize] {
                            self.i += 1;
                        }
                        if self.i >= 16 {
                            flow!(self.after_mapping());
                        }
                    }
                }
                BZ_X_SELECTOR_1 => {
                    let v = need!(3) as i32;
                    self.n_groups = v;
                    if v < 2 || v > BZ_N_GROUPS as i32 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.state = BZ_X_SELECTOR_2;
                }
                BZ_X_SELECTOR_2 => {
                    let v = need!(15) as i32;
                    self.n_selectors = v;
                    if v < 1 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.i = 0;
                    self.j = 0;
                    self.state = BZ_X_SELECTOR_3;
                }
                BZ_X_SELECTOR_3 => {
                    let uc = need!(1);
                    if uc == 0 {
                        // Having more than BZ_MAX_SELECTORS doesn't make much sense
                        // but some implementations "round up", so ignore those.
                        if (self.i as usize) < BZ_MAX_SELECTORS {
                            self.selector_mtf[self.i as usize] = self.j as u8;
                        }
                        self.i += 1;
                        self.j = 0;
                        if self.i >= self.n_selectors {
                            flow!(self.after_selectors());
                        }
                    } else {
                        self.j += 1;
                        if self.j >= self.n_groups {
                            ret_err!(BZ_DATA_ERROR);
                        }
                    }
                }
                BZ_X_CODING_1 => {
                    self.curr = need!(5) as i32;
                    self.i = 0;
                    if self.curr < 1 || self.curr > 20 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.state = BZ_X_CODING_2;
                }
                BZ_X_CODING_2 => {
                    let uc = need!(1);
                    if uc == 0 {
                        self.len[self.t as usize][self.i as usize] = self.curr as u8;
                        self.i += 1;
                        if self.i < self.alpha_size {
                            if self.curr < 1 || self.curr > 20 {
                                ret_err!(BZ_DATA_ERROR);
                            }
                        } else {
                            self.t += 1;
                            if self.t < self.n_groups {
                                self.state = BZ_X_CODING_1;
                            } else {
                                flow!(self.after_coding());
                            }
                        }
                    } else {
                        self.state = BZ_X_CODING_3;
                    }
                }
                BZ_X_CODING_3 => {
                    let uc = need!(1);
                    if uc == 0 {
                        self.curr += 1;
                    } else {
                        self.curr -= 1;
                    }
                    if self.curr < 1 || self.curr > 20 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.state = BZ_X_CODING_2;
                }
                BZ_X_MTF_1 | BZ_X_MTF_3 | BZ_X_MTF_5 => {
                    let l2 = self.state + 1;
                    self.zvec = need!(self.zn) as i32;
                    match self.mtf_check(l2) {
                        Err(e) => ret_err!(e),
                        Ok(None) => {}
                        Ok(Some(sym)) => {
                            self.next_sym = sym;
                            let ctx = l2 - 1;
                            flow!(self.mtf_delivered(ctx));
                        }
                    }
                }
                BZ_X_MTF_2 | BZ_X_MTF_4 | BZ_X_MTF_6 => {
                    let l2 = self.state;
                    let zj = need!(1) as i32;
                    self.zvec = (self.zvec << 1) | zj;
                    match self.mtf_check(l2) {
                        Err(e) => ret_err!(e),
                        Ok(None) => {}
                        Ok(Some(sym)) => {
                            self.next_sym = sym;
                            let ctx = l2 - 1;
                            flow!(self.mtf_delivered(ctx));
                        }
                    }
                }
                BZ_X_ENDHDR_2 => {
                    let uc = need!(8);
                    if uc != 0x72 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.state = BZ_X_ENDHDR_3;
                }
                BZ_X_ENDHDR_3 => {
                    let uc = need!(8);
                    if uc != 0x45 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.state = BZ_X_ENDHDR_4;
                }
                BZ_X_ENDHDR_4 => {
                    let uc = need!(8);
                    if uc != 0x38 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.state = BZ_X_ENDHDR_5;
                }
                BZ_X_ENDHDR_5 => {
                    let uc = need!(8);
                    if uc != 0x50 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.state = BZ_X_ENDHDR_6;
                }
                BZ_X_ENDHDR_6 => {
                    let uc = need!(8);
                    if uc != 0x90 {
                        ret_err!(BZ_DATA_ERROR);
                    }
                    self.stored_combined_crc = 0;
                    self.state = BZ_X_CCRC_1;
                }
                BZ_X_CCRC_1 | BZ_X_CCRC_2 | BZ_X_CCRC_3 | BZ_X_CCRC_4 => {
                    let uc = need!(8);
                    self.stored_combined_crc = (self.stored_combined_crc << 8) | uc;
                    if self.state == BZ_X_CCRC_4 {
                        self.state = BZ_X_IDLE;
                        return BZ_STREAM_END;
                    }
                    self.state += 1;
                }
                // C: `default: AssertH(False, 4001)`
                _ => return BZ_SEQUENCE_ERROR,
            }
        }
    }

    /// Mapping table received: `makeMaps_d`, then arm SELECTOR_1.
    fn after_mapping(&mut self) -> Flow {
        self.n_in_use = 0;
        for i in 0..256usize {
            if self.in_use[i] {
                self.seq_to_unseq[self.n_in_use as usize] = i as u8;
                self.n_in_use += 1;
            }
        }
        if self.n_in_use == 0 {
            return Flow::Return(BZ_DATA_ERROR);
        }
        self.alpha_size = self.n_in_use + 2;
        self.state = BZ_X_SELECTOR_1;
        Flow::Continue
    }

    /// All selectors received: undo their MTF, arm CODING_1.
    fn after_selectors(&mut self) -> Flow {
        if self.n_selectors > BZ_MAX_SELECTORS as i32 {
            self.n_selectors = BZ_MAX_SELECTORS as i32;
        }

        // DEVIATION: C declares `pos[BZ_N_GROUPS]` and indexes it with a selector
        // that can be >= n_groups when the state machine is resumed after a
        // BZ_DATA_ERROR (out-of-bounds read/write in C, undefined behaviour).
        // Here the table has 256 slots (zero beyond n_groups) so it cannot panic.
        let mut pos = [0u8; 256];
        for v in 0..self.n_groups as usize {
            pos[v] = v as u8;
        }
        for i in 0..self.n_selectors as usize {
            let mut v = usize::from(self.selector_mtf[i]);
            let tmp = pos[v];
            while v > 0 {
                pos[v] = pos[v - 1];
                v -= 1;
            }
            pos[0] = tmp;
            self.selector[i] = tmp;
        }

        // Now the coding tables
        self.t = 0;
        self.state = BZ_X_CODING_1;
        Flow::Continue
    }

    /// All coding tables received: build decode tables, MTF init, arm MTF_1.
    fn after_coding(&mut self) -> Flow {
        let alpha_size = self.alpha_size as usize;
        for t in 0..self.n_groups as usize {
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
            hb_create_decode_tables(
                &mut self.limit[t],
                &mut self.base[t],
                &mut self.perm[t],
                &self.len[t],
                min_len,
                max_len,
                alpha_size,
            );
            self.min_lens[t] = min_len;
        }

        // Now the MTF values
        self.eob = self.n_in_use + 1;
        self.nblock_max = 100_000 * self.block_size_100k;
        self.group_no = -1;
        self.group_pos = 0;

        self.unzftab = [0; 256];

        // MTF init
        {
            let mut kk = MTFA_SIZE as i32 - 1;
            for ii in (0..(256 / MTFL_SIZE)).rev() {
                for jj in (0..MTFL_SIZE).rev() {
                    self.mtfa[kk as usize] = (ii * MTFL_SIZE + jj) as u8;
                    kk -= 1;
                }
                self.mtfbase[ii as usize] = kk + 1;
            }
        }

        self.nblock = 0;
        self.mtf_enter(BZ_X_MTF_1)
    }

    /// Continuation after `GET_MTF_VAL` yielded `next_sym` in context `ctx`
    /// (the first label of the pair: MTF_1, MTF_3 or MTF_5).
    fn mtf_delivered(&mut self, ctx: i32) -> Flow {
        match ctx {
            BZ_X_MTF_3 => {
                if self.next_sym == i32::from(BZ_RUNA) || self.next_sym == i32::from(BZ_RUNB) {
                    self.run_step()
                } else {
                    self.end_run()
                }
            }
            _ => self.mtf_top(),
        }
    }
}
