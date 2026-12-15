//! LZ encoder framework and match finders:
//! C: liblzma/lz/lz_encoder.c, lz_encoder.h, lz_encoder_mf.c, lz_encoder_hash.h
use crate::common::types::*;
use crate::common::NextCoder;

/// `lzma_match`.
#[derive(Clone, Copy, Default, Debug)]
pub struct Match {
    pub len: u32,
    pub dist: u32,
}

// C: lz_encoder_hash.h
pub const HASH_2_SIZE: u32 = 1 << 10;
pub const HASH_3_SIZE: u32 = 1 << 16;
pub const HASH_2_MASK: u32 = HASH_2_SIZE - 1;
pub const HASH_3_MASK: u32 = HASH_3_SIZE - 1;
pub const FIX_3_HASH_SIZE: u32 = HASH_2_SIZE;
pub const FIX_4_HASH_SIZE: u32 = HASH_2_SIZE + HASH_3_SIZE;

/// The hash table of the match finders is the first CRC32 table (`lzma_crc32_table[0]`).
const fn gen_hash_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = i as u32;
        let mut j = 0;
        while j < 8 {
            r = if r & 1 != 0 {
                (r >> 1) ^ 0xEDB8_8320
            } else {
                r >> 1
            };
            j += 1;
        }
        t[i] = r;
        i += 1;
    }
    t
}
static HASH_TABLE: [u32; 256] = gen_hash_table();

/// `LZMA_MEMCMPLEN_EXTRA` is irrelevant to the result; the buffer still gets a zeroed tail
/// of this size so reads one past the written data (as in the C) stay in bounds.
const MEMCMPLEN_EXTRA: usize = 8;

const EMPTY_HASH_VALUE: u32 = 0;
const MUST_NORMALIZE_POS: u32 = u32::MAX;

pub use crate::common::filter_common::LZMA_MEMUSAGE_BASE;

/// `lzma_lz_options`.
#[derive(Clone, Debug)]
pub struct LzOptions {
    pub before_size: usize,
    pub dict_size: usize,
    pub after_size: usize,
    pub match_len_max: usize,
    pub nice_len: usize,
    pub match_finder: MatchFinder,
    pub depth: u32,
    pub preset_dict: Vec<u8>,
}

#[inline(always)]
pub fn mf_get_hash_bytes(mf: MatchFinder) -> u32 {
    (mf as u32) & 0x0F
}

/// `lzma_memcmplen`: index of the first mismatch of `buf[i1..]` and `buf[i2..]` at or after
/// `len`, capped at `limit`.
#[inline(always)]
pub fn memcmplen(buf: &[u8], i1: usize, i2: usize, mut len: u32, limit: u32) -> u32 {
    debug_assert!(len <= limit);
    while len < limit && buf[i1 + len as usize] == buf[i2 + len as usize] {
        len += 1;
    }
    len
}

/// `lzma_mf`.
pub struct Mf {
    pub buffer: Vec<u8>,
    pub size: u32,
    pub keep_size_before: u32,
    pub keep_size_after: u32,
    pub offset: u32,
    pub read_pos: u32,
    pub read_ahead: u32,
    pub read_limit: u32,
    pub write_pos: u32,
    pub pending: u32,
    pub kind: MatchFinder,
    pub hash: Vec<u32>,
    pub son: Vec<u32>,
    pub cyclic_pos: u32,
    pub cyclic_size: u32,
    pub hash_mask: u32,
    pub depth: u32,
    pub nice_len: u32,
    pub match_len_max: u32,
    pub action: Action,
    pub hash_count: u32,
    pub sons_count: u32,
}

impl Mf {
    pub fn empty() -> Mf {
        Mf {
            buffer: Vec::new(),
            size: 0,
            keep_size_before: 0,
            keep_size_after: 0,
            offset: 0,
            read_pos: 0,
            read_ahead: 0,
            read_limit: 0,
            write_pos: 0,
            pending: 0,
            kind: MatchFinder::Hc3,
            hash: Vec::new(),
            son: Vec::new(),
            cyclic_pos: 0,
            cyclic_size: 0,
            hash_mask: 0,
            depth: 0,
            nice_len: 0,
            match_len_max: 0,
            action: Action::Run,
            hash_count: 0,
            sons_count: 0,
        }
    }

    // C: lz_encoder.h:mf_avail
    #[inline(always)]
    pub fn avail(&self) -> u32 {
        self.write_pos - self.read_pos
    }

    // C: lz_encoder.h:mf_unencoded
    #[inline(always)]
    pub fn unencoded(&self) -> u32 {
        self.write_pos - self.read_pos + self.read_ahead
    }

    // C: lz_encoder.h:mf_position
    #[inline(always)]
    pub fn position(&self) -> u32 {
        self.read_pos - self.read_ahead
    }

    // C: lz_encoder.h:mf_skip
    #[inline]
    pub fn skip_n(&mut self, amount: u32) {
        if amount != 0 {
            self.skip(amount);
            self.read_ahead += amount;
        }
    }

    // C: lz_encoder.h:mf_read
    pub fn read(&mut self, out: &mut [u8], out_pos: &mut usize, left: &mut usize) {
        let out_avail = out.len() - *out_pos;
        let copy_size = out_avail.min(*left);
        debug_assert!(self.read_ahead == 0);
        debug_assert!(self.read_pos as usize >= *left);
        let start = self.read_pos as usize - *left;
        out[*out_pos..*out_pos + copy_size].copy_from_slice(&self.buffer[start..start + copy_size]);
        *out_pos += copy_size;
        *left -= copy_size;
    }

    // C: lz_encoder_mf.c:lzma_mf_find
    pub fn find(&mut self, count_ptr: &mut u32, matches: &mut [Match]) -> u32 {
        let count = self.find_raw(matches);
        let mut len_best = 0;
        if count > 0 {
            len_best = matches[count as usize - 1].len;
            if len_best == self.nice_len {
                let mut limit = self.avail() + 1;
                if limit > self.match_len_max {
                    limit = self.match_len_max;
                }
                let p1 = self.read_pos as usize - 1;
                let p2 = p1 - matches[count as usize - 1].dist as usize - 1;
                len_best = memcmplen(&self.buffer, p1, p2, len_best, limit);
            }
        }
        *count_ptr = count;
        self.read_ahead += 1;
        len_best
    }

    fn find_raw(&mut self, matches: &mut [Match]) -> u32 {
        match self.kind {
            MatchFinder::Hc3 => self.hc3_find(matches),
            MatchFinder::Hc4 => self.hc4_find(matches),
            MatchFinder::Bt2 => self.bt2_find(matches),
            MatchFinder::Bt3 => self.bt3_find(matches),
            MatchFinder::Bt4 => self.bt4_find(matches),
        }
    }

    pub fn skip(&mut self, amount: u32) {
        match self.kind {
            MatchFinder::Hc3 => self.hc3_skip(amount),
            MatchFinder::Hc4 => self.hc4_skip(amount),
            MatchFinder::Bt2 => self.bt2_skip(amount),
            MatchFinder::Bt3 => self.bt3_skip(amount),
            MatchFinder::Bt4 => self.bt4_skip(amount),
        }
    }

    // C: lz_encoder_mf.c:normalize
    fn normalize(&mut self) {
        debug_assert!(self.read_pos.wrapping_add(self.offset) == MUST_NORMALIZE_POS);
        let subvalue = MUST_NORMALIZE_POS - self.cyclic_size;
        for h in self.hash.iter_mut().take(self.hash_count as usize) {
            if *h <= subvalue {
                *h = EMPTY_HASH_VALUE;
            } else {
                *h -= subvalue;
            }
        }
        for s in self.son.iter_mut().take(self.sons_count as usize) {
            if *s <= subvalue {
                *s = EMPTY_HASH_VALUE;
            } else {
                *s -= subvalue;
            }
        }
        self.offset -= subvalue;
    }

    // C: lz_encoder_mf.c:move_pos
    #[inline]
    fn move_pos(&mut self) {
        self.cyclic_pos += 1;
        if self.cyclic_pos == self.cyclic_size {
            self.cyclic_pos = 0;
        }
        self.read_pos += 1;
        debug_assert!(self.read_pos <= self.write_pos);
        if self.read_pos.wrapping_add(self.offset) == u32::MAX {
            self.normalize();
        }
    }

    // C: lz_encoder_mf.c:move_pending
    #[inline]
    fn move_pending(&mut self) {
        self.read_pos += 1;
        debug_assert!(self.read_pos <= self.write_pos);
        self.pending += 1;
    }

    /// C: lz_encoder_mf.c `header()`. Returns `None` when the caller must "return/continue"
    /// (after `move_pending`), else `(len_limit, cur, pos)`.
    #[inline(always)]
    fn header(&mut self, is_bt: bool, len_min: u32) -> Option<(u32, usize, u32)> {
        let mut len_limit = self.avail();
        if self.nice_len <= len_limit {
            len_limit = self.nice_len;
        } else if len_limit < len_min || (is_bt && self.action == Action::SyncFlush) {
            debug_assert!(self.action != Action::Run);
            self.move_pending();
            return None;
        }
        Some((
            len_limit,
            self.read_pos as usize,
            self.read_pos.wrapping_add(self.offset),
        ))
    }

    #[inline(always)]
    fn hc_skip(&mut self, cur_match: u32) {
        self.son[self.cyclic_pos as usize] = cur_match;
        self.move_pos();
    }

    // C: lz_encoder_mf.c:hc_find_func. Returns the number of matches appended.
    #[allow(clippy::too_many_arguments)]
    fn hc_find_func(
        &self,
        len_limit: u32,
        pos: u32,
        cur: usize,
        mut cur_match: u32,
        mut depth: u32,
        son: &mut [u32],
        matches: &mut [Match],
        mut len_best: u32,
    ) -> u32 {
        let cyclic_pos = self.cyclic_pos;
        let cyclic_size = self.cyclic_size;
        let buf = &self.buffer;
        let mut n = 0usize;
        son[cyclic_pos as usize] = cur_match;
        loop {
            let delta = pos.wrapping_sub(cur_match);
            let d = depth;
            depth = depth.wrapping_sub(1);
            if d == 0 || delta >= cyclic_size {
                return n as u32;
            }
            let pb = cur - delta as usize;
            let idx = cyclic_pos
                .wrapping_sub(delta)
                .wrapping_add(if delta > cyclic_pos { cyclic_size } else { 0 });
            cur_match = son[idx as usize];
            if buf[pb + len_best as usize] == buf[cur + len_best as usize] && buf[pb] == buf[cur] {
                let len = memcmplen(buf, pb, cur, 1, len_limit);
                if len_best < len {
                    len_best = len;
                    matches[n] = Match {
                        len,
                        dist: delta - 1,
                    };
                    n += 1;
                    if len == len_limit {
                        return n as u32;
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn call_hc_find(
        &mut self,
        len_limit: u32,
        pos: u32,
        cur: usize,
        cur_match: u32,
        matches: &mut [Match],
        mc: u32,
        len_best: u32,
    ) -> u32 {
        let mut son = std::mem::take(&mut self.son);
        let added = self.hc_find_func(
            len_limit,
            pos,
            cur,
            cur_match,
            self.depth,
            &mut son,
            &mut matches[mc as usize..],
            len_best,
        );
        self.son = son;
        self.move_pos();
        mc + added
    }

    // C: lz_encoder_mf.c:bt_find_func
    #[allow(clippy::too_many_arguments)]
    fn bt_find_func(
        &self,
        len_limit: u32,
        pos: u32,
        cur: usize,
        mut cur_match: u32,
        mut depth: u32,
        son: &mut [u32],
        matches: &mut [Match],
        mut len_best: u32,
    ) -> u32 {
        let cyclic_pos = self.cyclic_pos;
        let cyclic_size = self.cyclic_size;
        let buf = &self.buffer;
        let mut n = 0usize;
        // ptr0 / ptr1 are indices into son
        let mut ptr0 = ((cyclic_pos as usize) << 1) + 1;
        let mut ptr1 = (cyclic_pos as usize) << 1;
        let mut len0: u32 = 0;
        let mut len1: u32 = 0;
        loop {
            let delta = pos.wrapping_sub(cur_match);
            let d = depth;
            depth = depth.wrapping_sub(1);
            if d == 0 || delta >= cyclic_size {
                son[ptr0] = EMPTY_HASH_VALUE;
                son[ptr1] = EMPTY_HASH_VALUE;
                return n as u32;
            }
            let pair = ((cyclic_pos
                .wrapping_sub(delta)
                .wrapping_add(if delta > cyclic_pos { cyclic_size } else { 0 }))
                as usize)
                << 1;
            let pb = cur - delta as usize;
            let mut len = len0.min(len1);
            if buf[pb + len as usize] == buf[cur + len as usize] {
                len = memcmplen(buf, pb, cur, len + 1, len_limit);
                if len_best < len {
                    len_best = len;
                    matches[n] = Match {
                        len,
                        dist: delta - 1,
                    };
                    n += 1;
                    if len == len_limit {
                        son[ptr1] = son[pair];
                        son[ptr0] = son[pair + 1];
                        return n as u32;
                    }
                }
            }
            if buf[pb + len as usize] < buf[cur + len as usize] {
                son[ptr1] = cur_match;
                ptr1 = pair + 1;
                cur_match = son[ptr1];
                len1 = len;
            } else {
                son[ptr0] = cur_match;
                ptr0 = pair;
                cur_match = son[ptr0];
                len0 = len;
            }
        }
    }

    // C: lz_encoder_mf.c:bt_skip_func
    fn bt_skip_func(
        &self,
        len_limit: u32,
        pos: u32,
        cur: usize,
        mut cur_match: u32,
        mut depth: u32,
        son: &mut [u32],
    ) {
        let cyclic_pos = self.cyclic_pos;
        let cyclic_size = self.cyclic_size;
        let buf = &self.buffer;
        let mut ptr0 = ((cyclic_pos as usize) << 1) + 1;
        let mut ptr1 = (cyclic_pos as usize) << 1;
        let mut len0: u32 = 0;
        let mut len1: u32 = 0;
        loop {
            let delta = pos.wrapping_sub(cur_match);
            let d = depth;
            depth = depth.wrapping_sub(1);
            if d == 0 || delta >= cyclic_size {
                son[ptr0] = EMPTY_HASH_VALUE;
                son[ptr1] = EMPTY_HASH_VALUE;
                return;
            }
            let pair = ((cyclic_pos
                .wrapping_sub(delta)
                .wrapping_add(if delta > cyclic_pos { cyclic_size } else { 0 }))
                as usize)
                << 1;
            let pb = cur - delta as usize;
            let mut len = len0.min(len1);
            if buf[pb + len as usize] == buf[cur + len as usize] {
                len = memcmplen(buf, pb, cur, len + 1, len_limit);
                if len == len_limit {
                    son[ptr1] = son[pair];
                    son[ptr0] = son[pair + 1];
                    return;
                }
            }
            if buf[pb + len as usize] < buf[cur + len as usize] {
                son[ptr1] = cur_match;
                ptr1 = pair + 1;
                cur_match = son[ptr1];
                len1 = len;
            } else {
                son[ptr0] = cur_match;
                ptr0 = pair;
                cur_match = son[ptr0];
                len0 = len;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn call_bt_find(
        &mut self,
        len_limit: u32,
        pos: u32,
        cur: usize,
        cur_match: u32,
        matches: &mut [Match],
        mc: u32,
        len_best: u32,
    ) -> u32 {
        let mut son = std::mem::take(&mut self.son);
        let added = self.bt_find_func(
            len_limit,
            pos,
            cur,
            cur_match,
            self.depth,
            &mut son,
            &mut matches[mc as usize..],
            len_best,
        );
        self.son = son;
        self.move_pos();
        mc + added
    }

    fn bt_skip(&mut self, len_limit: u32, pos: u32, cur: usize, cur_match: u32) {
        let mut son = std::mem::take(&mut self.son);
        self.bt_skip_func(len_limit, pos, cur, cur_match, self.depth, &mut son);
        self.son = son;
        self.move_pos();
    }

    #[inline(always)]
    fn hash3(&self, cur: usize) -> (u32, u32) {
        let b = &self.buffer;
        let temp = HASH_TABLE[b[cur] as usize] ^ b[cur + 1] as u32;
        let hash_2_value = temp & HASH_2_MASK;
        let hash_value = (temp ^ ((b[cur + 2] as u32) << 8)) & self.hash_mask;
        (hash_2_value, hash_value)
    }

    #[inline(always)]
    fn hash4(&self, cur: usize) -> (u32, u32, u32) {
        let b = &self.buffer;
        let temp = HASH_TABLE[b[cur] as usize] ^ b[cur + 1] as u32;
        let hash_2_value = temp & HASH_2_MASK;
        let hash_3_value = (temp ^ ((b[cur + 2] as u32) << 8)) & HASH_3_MASK;
        let hash_value =
            (temp ^ ((b[cur + 2] as u32) << 8) ^ (HASH_TABLE[b[cur + 3] as usize] << 5))
                & self.hash_mask;
        (hash_2_value, hash_3_value, hash_value)
    }

    // ---------------------------------------------------------------- hc3

    // C: lz_encoder_mf.c:lzma_mf_hc3_find
    fn hc3_find(&mut self, matches: &mut [Match]) -> u32 {
        let Some((len_limit, cur, pos)) = self.header(false, 3) else {
            return 0;
        };
        let mut matches_count = 0u32;
        let (hash_2_value, hash_value) = self.hash3(cur);
        let delta2 = pos.wrapping_sub(self.hash[hash_2_value as usize]);
        let cur_match = self.hash[(FIX_3_HASH_SIZE + hash_value) as usize];
        self.hash[hash_2_value as usize] = pos;
        self.hash[(FIX_3_HASH_SIZE + hash_value) as usize] = pos;
        let mut len_best = 2;
        if delta2 < self.cyclic_size && self.buffer[cur - delta2 as usize] == self.buffer[cur] {
            len_best = memcmplen(
                &self.buffer,
                cur - delta2 as usize,
                cur,
                len_best,
                len_limit,
            );
            matches[0] = Match {
                len: len_best,
                dist: delta2 - 1,
            };
            matches_count = 1;
            if len_best == len_limit {
                self.hc_skip(cur_match);
                return 1;
            }
        }
        self.call_hc_find(
            len_limit,
            pos,
            cur,
            cur_match,
            matches,
            matches_count,
            len_best,
        )
    }

    // C: lz_encoder_mf.c:lzma_mf_hc3_skip
    fn hc3_skip(&mut self, mut amount: u32) {
        loop {
            if self.avail() < 3 {
                self.move_pending();
            } else {
                let cur = self.read_pos as usize;
                let pos = self.read_pos.wrapping_add(self.offset);
                let (hash_2_value, hash_value) = self.hash3(cur);
                let cur_match = self.hash[(FIX_3_HASH_SIZE + hash_value) as usize];
                self.hash[hash_2_value as usize] = pos;
                self.hash[(FIX_3_HASH_SIZE + hash_value) as usize] = pos;
                self.hc_skip(cur_match);
            }
            amount -= 1;
            if amount == 0 {
                break;
            }
        }
    }

    // ---------------------------------------------------------------- hc4

    // C: lz_encoder_mf.c:lzma_mf_hc4_find
    fn hc4_find(&mut self, matches: &mut [Match]) -> u32 {
        let Some((len_limit, cur, pos)) = self.header(false, 4) else {
            return 0;
        };
        let mut matches_count = 0u32;
        let (hash_2_value, hash_3_value, hash_value) = self.hash4(cur);
        let mut delta2 = pos.wrapping_sub(self.hash[hash_2_value as usize]);
        let delta3 = pos.wrapping_sub(self.hash[(FIX_3_HASH_SIZE + hash_3_value) as usize]);
        let cur_match = self.hash[(FIX_4_HASH_SIZE + hash_value) as usize];
        self.hash[hash_2_value as usize] = pos;
        self.hash[(FIX_3_HASH_SIZE + hash_3_value) as usize] = pos;
        self.hash[(FIX_4_HASH_SIZE + hash_value) as usize] = pos;
        let mut len_best = 1;
        if delta2 < self.cyclic_size && self.buffer[cur - delta2 as usize] == self.buffer[cur] {
            len_best = 2;
            matches[0].len = 2;
            matches[0].dist = delta2 - 1;
            matches_count = 1;
        }
        if delta2 != delta3
            && delta3 < self.cyclic_size
            && self.buffer[cur - delta3 as usize] == self.buffer[cur]
        {
            len_best = 3;
            matches[matches_count as usize].dist = delta3 - 1;
            matches_count += 1;
            delta2 = delta3;
        }
        if matches_count != 0 {
            len_best = memcmplen(
                &self.buffer,
                cur - delta2 as usize,
                cur,
                len_best,
                len_limit,
            );
            matches[matches_count as usize - 1].len = len_best;
            if len_best == len_limit {
                self.hc_skip(cur_match);
                return matches_count;
            }
        }
        if len_best < 3 {
            len_best = 3;
        }
        self.call_hc_find(
            len_limit,
            pos,
            cur,
            cur_match,
            matches,
            matches_count,
            len_best,
        )
    }

    // C: lz_encoder_mf.c:lzma_mf_hc4_skip
    fn hc4_skip(&mut self, mut amount: u32) {
        loop {
            if self.avail() < 4 {
                self.move_pending();
            } else {
                let cur = self.read_pos as usize;
                let pos = self.read_pos.wrapping_add(self.offset);
                let (hash_2_value, hash_3_value, hash_value) = self.hash4(cur);
                let cur_match = self.hash[(FIX_4_HASH_SIZE + hash_value) as usize];
                self.hash[hash_2_value as usize] = pos;
                self.hash[(FIX_3_HASH_SIZE + hash_3_value) as usize] = pos;
                self.hash[(FIX_4_HASH_SIZE + hash_value) as usize] = pos;
                self.hc_skip(cur_match);
            }
            amount -= 1;
            if amount == 0 {
                break;
            }
        }
    }

    // ---------------------------------------------------------------- bt2

    // C: lz_encoder_mf.c:lzma_mf_bt2_find
    fn bt2_find(&mut self, matches: &mut [Match]) -> u32 {
        let Some((len_limit, cur, pos)) = self.header(true, 2) else {
            return 0;
        };
        let hash_value = self.buffer[cur] as u32 | ((self.buffer[cur + 1] as u32) << 8);
        let cur_match = self.hash[hash_value as usize];
        self.hash[hash_value as usize] = pos;
        self.call_bt_find(len_limit, pos, cur, cur_match, matches, 0, 1)
    }

    // C: lz_encoder_mf.c:lzma_mf_bt2_skip
    fn bt2_skip(&mut self, mut amount: u32) {
        loop {
            if let Some((len_limit, cur, pos)) = self.header(true, 2) {
                let hash_value = self.buffer[cur] as u32 | ((self.buffer[cur + 1] as u32) << 8);
                let cur_match = self.hash[hash_value as usize];
                self.hash[hash_value as usize] = pos;
                self.bt_skip(len_limit, pos, cur, cur_match);
            }
            amount -= 1;
            if amount == 0 {
                break;
            }
        }
    }

    // ---------------------------------------------------------------- bt3

    // C: lz_encoder_mf.c:lzma_mf_bt3_find
    fn bt3_find(&mut self, matches: &mut [Match]) -> u32 {
        let Some((len_limit, cur, pos)) = self.header(true, 3) else {
            return 0;
        };
        let mut matches_count = 0u32;
        let (hash_2_value, hash_value) = self.hash3(cur);
        let delta2 = pos.wrapping_sub(self.hash[hash_2_value as usize]);
        let cur_match = self.hash[(FIX_3_HASH_SIZE + hash_value) as usize];
        self.hash[hash_2_value as usize] = pos;
        self.hash[(FIX_3_HASH_SIZE + hash_value) as usize] = pos;
        let mut len_best = 2;
        if delta2 < self.cyclic_size && self.buffer[cur - delta2 as usize] == self.buffer[cur] {
            len_best = memcmplen(
                &self.buffer,
                cur,
                cur - delta2 as usize,
                len_best,
                len_limit,
            );
            matches[0] = Match {
                len: len_best,
                dist: delta2 - 1,
            };
            matches_count = 1;
            if len_best == len_limit {
                self.bt_skip(len_limit, pos, cur, cur_match);
                return 1;
            }
        }
        self.call_bt_find(
            len_limit,
            pos,
            cur,
            cur_match,
            matches,
            matches_count,
            len_best,
        )
    }

    // C: lz_encoder_mf.c:lzma_mf_bt3_skip
    fn bt3_skip(&mut self, mut amount: u32) {
        loop {
            if let Some((len_limit, cur, pos)) = self.header(true, 3) {
                let (hash_2_value, hash_value) = self.hash3(cur);
                let cur_match = self.hash[(FIX_3_HASH_SIZE + hash_value) as usize];
                self.hash[hash_2_value as usize] = pos;
                self.hash[(FIX_3_HASH_SIZE + hash_value) as usize] = pos;
                self.bt_skip(len_limit, pos, cur, cur_match);
            }
            amount -= 1;
            if amount == 0 {
                break;
            }
        }
    }

    // ---------------------------------------------------------------- bt4

    // C: lz_encoder_mf.c:lzma_mf_bt4_find
    fn bt4_find(&mut self, matches: &mut [Match]) -> u32 {
        let Some((len_limit, cur, pos)) = self.header(true, 4) else {
            return 0;
        };
        let mut matches_count = 0u32;
        let (hash_2_value, hash_3_value, hash_value) = self.hash4(cur);
        let mut delta2 = pos.wrapping_sub(self.hash[hash_2_value as usize]);
        let delta3 = pos.wrapping_sub(self.hash[(FIX_3_HASH_SIZE + hash_3_value) as usize]);
        let cur_match = self.hash[(FIX_4_HASH_SIZE + hash_value) as usize];
        self.hash[hash_2_value as usize] = pos;
        self.hash[(FIX_3_HASH_SIZE + hash_3_value) as usize] = pos;
        self.hash[(FIX_4_HASH_SIZE + hash_value) as usize] = pos;
        let mut len_best = 1;
        if delta2 < self.cyclic_size && self.buffer[cur - delta2 as usize] == self.buffer[cur] {
            len_best = 2;
            matches[0].len = 2;
            matches[0].dist = delta2 - 1;
            matches_count = 1;
        }
        if delta2 != delta3
            && delta3 < self.cyclic_size
            && self.buffer[cur - delta3 as usize] == self.buffer[cur]
        {
            len_best = 3;
            matches[matches_count as usize].dist = delta3 - 1;
            matches_count += 1;
            delta2 = delta3;
        }
        if matches_count != 0 {
            len_best = memcmplen(
                &self.buffer,
                cur,
                cur - delta2 as usize,
                len_best,
                len_limit,
            );
            matches[matches_count as usize - 1].len = len_best;
            if len_best == len_limit {
                self.bt_skip(len_limit, pos, cur, cur_match);
                return matches_count;
            }
        }
        if len_best < 3 {
            len_best = 3;
        }
        self.call_bt_find(
            len_limit,
            pos,
            cur,
            cur_match,
            matches,
            matches_count,
            len_best,
        )
    }

    // C: lz_encoder_mf.c:lzma_mf_bt4_skip
    fn bt4_skip(&mut self, mut amount: u32) {
        loop {
            if let Some((len_limit, cur, pos)) = self.header(true, 4) {
                let (hash_2_value, hash_3_value, hash_value) = self.hash4(cur);
                let cur_match = self.hash[(FIX_4_HASH_SIZE + hash_value) as usize];
                self.hash[hash_2_value as usize] = pos;
                self.hash[(FIX_3_HASH_SIZE + hash_3_value) as usize] = pos;
                self.hash[(FIX_4_HASH_SIZE + hash_value) as usize] = pos;
                self.bt_skip(len_limit, pos, cur, cur_match);
            }
            amount -= 1;
            if amount == 0 {
                break;
            }
        }
    }
}

// ====================================================================== LZ encoder framework

/// The LZ-based encoder (`lzma_lz_encoder`) plugged into the framework.
pub trait LzCode {
    /// `lz.code`
    fn code(&mut self, mf: &mut Mf, out: &mut [u8], out_pos: &mut usize, out_size: usize) -> Ret;
    /// `lz.options_update`
    fn options_update(&mut self, _filter: &Filter) -> Ret {
        Ret::ProgError
    }
    /// `lz.set_out_limit`
    fn set_out_limit(&mut self, _uncomp_size: &mut u64, _out_limit: u64) -> Ret {
        Ret::OptionsError
    }
}

/// `lzma_coder` of lz_encoder.c.
pub struct LzEncoder {
    pub lz: Box<dyn LzCode>,
    pub mf: Mf,
    pub next: Option<Box<dyn NextCoder>>,
}

// C: lzma_bufcpy
#[inline]
pub fn bufcpy(input: &[u8], in_pos: &mut usize, out: &mut [u8], out_pos: &mut usize) -> usize {
    let n = (input.len() - *in_pos).min(out.len() - *out_pos);
    if n > 0 {
        out[*out_pos..*out_pos + n].copy_from_slice(&input[*in_pos..*in_pos + n]);
        *in_pos += n;
        *out_pos += n;
    }
    n
}

// C: lz_encoder.c:lz_encoder_prepare. Returns true on error.
pub fn lz_encoder_prepare(mf: &mut Mf, lz_options: &LzOptions) -> bool {
    if lz_options.dict_size < LZMA_DICT_SIZE_MIN as usize
        || lz_options.dict_size > (1usize << 30) + (1usize << 29)
        || lz_options.nice_len > lz_options.match_len_max
    {
        return true;
    }
    mf.keep_size_before = (lz_options.before_size + lz_options.dict_size) as u32;
    mf.keep_size_after = (lz_options.after_size + lz_options.match_len_max) as u32;

    let mut reserve: u32 = (lz_options.dict_size / 2) as u32;
    if reserve > (1u32 << 30) {
        reserve /= 2;
    }
    reserve = reserve.wrapping_add(
        ((lz_options.before_size + lz_options.match_len_max + lz_options.after_size) / 2) as u32
            + (1u32 << 19),
    );
    mf.size = mf
        .keep_size_before
        .wrapping_add(reserve)
        .wrapping_add(mf.keep_size_after);

    mf.match_len_max = lz_options.match_len_max as u32;
    mf.nice_len = lz_options.nice_len as u32;
    mf.cyclic_size = lz_options.dict_size as u32 + 1;
    mf.kind = lz_options.match_finder;

    let hash_bytes = mf_get_hash_bytes(lz_options.match_finder);
    debug_assert!(hash_bytes <= mf.nice_len);
    let is_bt = (lz_options.match_finder as u32 & 0x10) != 0;
    let mut hs: u32;
    if hash_bytes == 2 {
        hs = 0xFFFF;
    } else {
        hs = (lz_options.dict_size as u32).wrapping_sub(1);
        hs |= hs >> 1;
        hs |= hs >> 2;
        hs |= hs >> 4;
        hs |= hs >> 8;
        hs >>= 1;
        hs |= 0xFFFF;
        if hs > (1u32 << 24) {
            if hash_bytes == 3 {
                hs = (1u32 << 24) - 1;
            } else {
                hs >>= 1;
            }
        }
    }
    mf.hash_mask = hs;
    hs += 1;
    if hash_bytes > 2 {
        hs += HASH_2_SIZE;
    }
    if hash_bytes > 3 {
        hs += HASH_3_SIZE;
    }
    mf.hash_count = hs;
    mf.sons_count = mf.cyclic_size;
    if is_bt {
        mf.sons_count *= 2;
    }
    mf.depth = lz_options.depth;
    if mf.depth == 0 {
        if is_bt {
            mf.depth = 16 + mf.nice_len / 2;
        } else {
            mf.depth = 4 + mf.nice_len / 4;
        }
    }
    false
}

// C: lz_encoder.c:lz_encoder_init. Returns true on allocation error.
fn lz_encoder_init(mf: &mut Mf, lz_options: &LzOptions) -> bool {
    mf.buffer = vec![0u8; mf.size as usize + MEMCMPLEN_EXTRA];
    mf.offset = mf.cyclic_size;
    mf.read_pos = 0;
    mf.read_ahead = 0;
    mf.read_limit = 0;
    mf.write_pos = 0;
    mf.pending = 0;
    mf.hash = vec![0u32; mf.hash_count as usize];
    mf.son = vec![0u32; mf.sons_count as usize];
    mf.cyclic_pos = 0;

    if !lz_options.preset_dict.is_empty() {
        let pd = &lz_options.preset_dict;
        mf.write_pos = (pd.len() as u64).min(mf.size as u64) as u32;
        let wp = mf.write_pos as usize;
        mf.buffer[..wp].copy_from_slice(&pd[pd.len() - wp..]);
        mf.action = Action::SyncFlush;
        let n = mf.write_pos;
        mf.skip(n);
    }
    mf.action = Action::Run;
    false
}

// C: lz_encoder.c:lzma_lz_encoder_memusage (the `sizeof(lzma_coder)` constant is `LZ_CODER_SIZE`).
pub const LZ_CODER_SIZE: u64 = 240;

pub fn lzma_lz_encoder_memusage(lz_options: &LzOptions) -> u64 {
    let mut mf = Mf::empty();
    if lz_encoder_prepare(&mut mf, lz_options) {
        return u64::MAX;
    }
    (mf.hash_count as u64 + mf.sons_count as u64) * 4 + mf.size as u64 + LZ_CODER_SIZE
}

impl LzEncoder {
    /// `lzma_lz_encoder_init` after the inner coder has been created and `lz_options` filled.
    pub fn new(
        lz: Box<dyn LzCode>,
        lz_options: &LzOptions,
        next: Option<Box<dyn NextCoder>>,
    ) -> Result<LzEncoder, Ret> {
        let mut mf = Mf::empty();
        if lz_encoder_prepare(&mut mf, lz_options) {
            return Err(Ret::OptionsError);
        }
        if lz_encoder_init(&mut mf, lz_options) {
            return Err(Ret::MemError);
        }
        Ok(LzEncoder { lz, mf, next })
    }

    // C: lz_encoder.c:move_window
    fn move_window(&mut self) {
        let mf = &mut self.mf;
        debug_assert!(mf.read_pos > mf.keep_size_before);
        let move_offset = (mf.read_pos - mf.keep_size_before) & !15u32;
        debug_assert!(mf.write_pos > move_offset);
        let move_size = (mf.write_pos - move_offset) as usize;
        debug_assert!(move_offset as usize + move_size <= mf.size as usize);
        mf.buffer
            .copy_within(move_offset as usize..move_offset as usize + move_size, 0);
        mf.offset += move_offset;
        mf.read_pos -= move_offset;
        mf.read_limit -= move_offset;
        mf.write_pos -= move_offset;
    }

    // C: lz_encoder.c:fill_window
    fn fill_window(&mut self, input: &[u8], in_pos: &mut usize, action: Action) -> Ret {
        debug_assert!(self.mf.read_pos <= self.mf.write_pos);
        if self.mf.read_pos >= self.mf.size - self.mf.keep_size_after {
            self.move_window();
        }
        let size = self.mf.size as usize;
        let mut write_pos = self.mf.write_pos as usize;
        let mut ret;
        match &mut self.next {
            None => {
                bufcpy(input, in_pos, &mut self.mf.buffer[..size], &mut write_pos);
                ret = if action != Action::Run && *in_pos == input.len() {
                    Ret::StreamEnd
                } else {
                    Ret::Ok
                };
            }
            Some(next) => {
                ret = next.code(
                    input,
                    in_pos,
                    &mut self.mf.buffer[..size],
                    &mut write_pos,
                    action,
                );
            }
        }
        self.mf.write_pos = write_pos as u32;
        for b in &mut self.mf.buffer[write_pos..write_pos + MEMCMPLEN_EXTRA] {
            *b = 0;
        }
        if ret == Ret::StreamEnd {
            debug_assert!(*in_pos == input.len());
            ret = Ret::Ok;
            self.mf.action = action;
            self.mf.read_limit = self.mf.write_pos;
        } else if self.mf.write_pos > self.mf.keep_size_after {
            self.mf.read_limit = self.mf.write_pos - self.mf.keep_size_after;
        }
        if self.mf.pending > 0 && self.mf.read_pos < self.mf.read_limit {
            let pending = self.mf.pending;
            self.mf.pending = 0;
            debug_assert!(self.mf.read_pos >= pending);
            self.mf.read_pos -= pending;
            self.mf.skip(pending);
        }
        ret
    }

    /// `lz_encoder_set_out_limit`.
    pub fn set_out_limit(&mut self, uncomp_size: &mut u64, out_limit: u64) -> Ret {
        if self.next.is_none() {
            return self.lz.set_out_limit(uncomp_size, out_limit);
        }
        Ret::OptionsError
    }
}

impl NextCoder for LzEncoder {
    // C: lz_encoder.c:lz_encode
    fn code(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        action: Action,
    ) -> Ret {
        let out_size = out.len();
        while *out_pos < out_size && (*in_pos < input.len() || action != Action::Run) {
            if self.mf.action == Action::Run && self.mf.read_pos >= self.mf.read_limit {
                let r = self.fill_window(input, in_pos, action);
                if r != Ret::Ok {
                    return r;
                }
            }
            let ret = self.lz.code(&mut self.mf, out, out_pos, out_size);
            if ret != Ret::Ok {
                self.mf.action = Action::Run;
                return ret;
            }
        }
        Ret::Ok
    }
}
