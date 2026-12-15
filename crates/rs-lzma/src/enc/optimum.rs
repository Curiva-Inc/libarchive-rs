//! Match/literal selection: C: liblzma/lzma/lzma_encoder_optimum_fast.c,
//! lzma_encoder_optimum_normal.c
use super::fastpos::get_dist_slot_2;
use super::lz::{memcmplen, Mf};
use super::lzma::*;
use super::price::*;
use crate::common::lzma_common::*;

#[inline(always)]
fn change_pair(small_dist: u32, big_dist: u32) -> bool {
    (big_dist >> 7) > small_dist
}

#[inline(always)]
fn not_equal_16(b: &[u8], a: usize, c: usize) -> bool {
    b[a] != b[c] || b[a + 1] != b[c + 1]
}

impl Lzma1Encoder {
    // C: lzma_encoder_optimum_fast.c:lzma_lzma_optimum_fast
    pub(super) fn optimum_fast(&mut self, mf: &mut Mf, back_res: &mut u32, len_res: &mut u32) {
        let nice_len = mf.nice_len;
        let mut len_main;
        let mut matches_count;
        if mf.read_ahead == 0 {
            let mut mc = 0;
            len_main = mf.find(&mut mc, &mut self.matches);
            matches_count = mc;
        } else {
            debug_assert!(mf.read_ahead == 1);
            len_main = self.longest_match_length;
            matches_count = self.matches_count;
        }

        let mut buf = mf.read_pos as usize - 1;
        let buf_avail = (mf.avail() + 1).min(MATCH_LEN_MAX);
        if buf_avail < 2 {
            *back_res = u32::MAX;
            *len_res = 1;
            return;
        }

        let mut rep_len = 0u32;
        let mut rep_index = 0u32;
        for i in 0..REPS as u32 {
            let buf_back = buf - self.reps[i as usize] as usize - 1;
            if not_equal_16(&mf.buffer, buf, buf_back) {
                continue;
            }
            let len = memcmplen(&mf.buffer, buf, buf_back, 2, buf_avail);
            if len >= nice_len {
                *back_res = i;
                *len_res = len;
                mf.skip_n(len - 1);
                return;
            }
            if len > rep_len {
                rep_index = i;
                rep_len = len;
            }
        }

        if len_main >= nice_len {
            *back_res = self.matches[matches_count as usize - 1].dist + REPS as u32;
            *len_res = len_main;
            mf.skip_n(len_main - 1);
            return;
        }

        let mut back_main = 0u32;
        if len_main >= 2 {
            back_main = self.matches[matches_count as usize - 1].dist;
            while matches_count > 1 && len_main == self.matches[matches_count as usize - 2].len + 1
            {
                if !change_pair(self.matches[matches_count as usize - 2].dist, back_main) {
                    break;
                }
                matches_count -= 1;
                len_main = self.matches[matches_count as usize - 1].len;
                back_main = self.matches[matches_count as usize - 1].dist;
            }
            if len_main == 2 && back_main >= 0x80 {
                len_main = 1;
            }
        }

        if rep_len >= 2
            && (rep_len + 1 >= len_main
                || (rep_len + 2 >= len_main && back_main > (1u32 << 9))
                || (rep_len + 3 >= len_main && back_main > (1u32 << 15)))
        {
            *back_res = rep_index;
            *len_res = rep_len;
            mf.skip_n(rep_len - 1);
            return;
        }

        if len_main < 2 || buf_avail <= 2 {
            *back_res = u32::MAX;
            *len_res = 1;
            return;
        }

        let mut mc = 0;
        self.longest_match_length = mf.find(&mut mc, &mut self.matches);
        self.matches_count = mc;

        if self.longest_match_length >= 2 {
            let new_dist = self.matches[self.matches_count as usize - 1].dist;
            if (self.longest_match_length >= len_main && new_dist < back_main)
                || (self.longest_match_length == len_main + 1 && !change_pair(back_main, new_dist))
                || (self.longest_match_length > len_main + 1)
                || (self.longest_match_length + 1 >= len_main
                    && len_main >= 3
                    && change_pair(new_dist, back_main))
            {
                *back_res = u32::MAX;
                *len_res = 1;
                return;
            }
        }

        buf += 1;
        let limit = 2.max(len_main - 1) as usize;
        for rep in self.reps {
            let b = buf - rep as usize - 1;
            if mf.buffer[buf..buf + limit] == mf.buffer[b..b + limit] {
                *back_res = u32::MAX;
                *len_res = 1;
                return;
            }
        }

        *back_res = back_main + REPS as u32;
        *len_res = len_main;
        mf.skip_n(len_main - 2);
    }

    // ------------------------------------------------------------------ prices

    // C: lzma_encoder_optimum_normal.c:get_literal_price
    fn get_literal_price(
        &self,
        pos: u32,
        prev_byte: u8,
        match_mode: bool,
        mut match_byte: u32,
        mut symbol: u32,
    ) -> u32 {
        let subcoder = LITERAL_OFF
            + literal_subcoder_index(
                self.literal_context_bits,
                self.literal_pos_mask,
                pos,
                prev_byte,
            );
        let mut price = 0;
        if !match_mode {
            price = rc_bittree_price(&self.probs[subcoder..], 8, symbol);
        } else {
            let mut offset: u32 = 0x100;
            symbol += 1u32 << 8;
            loop {
                match_byte <<= 1;
                let match_bit = match_byte & offset;
                let subcoder_index = offset + match_bit + (symbol >> 8);
                let bit = (symbol >> 7) & 1;
                price += rc_bit_price(self.probs[subcoder + subcoder_index as usize], bit);
                symbol <<= 1;
                offset &= !(match_byte ^ symbol);
                if symbol >= (1u32 << 16) {
                    break;
                }
            }
        }
        price
    }

    #[inline(always)]
    fn get_short_rep_price(&self, state: u32, pos_state: u32) -> u32 {
        let st = state as usize;
        rc_bit_0_price(self.probs[IS_REP0_OFF + st])
            + rc_bit_0_price(
                self.probs[IS_REP0_LONG_OFF + st * POS_STATES_MAX + pos_state as usize],
            )
    }

    #[inline(always)]
    fn get_pure_rep_price(&self, rep_index: u32, state: u32, pos_state: u32) -> u32 {
        let st = state as usize;
        let mut price;
        if rep_index == 0 {
            price = rc_bit_0_price(self.probs[IS_REP0_OFF + st]);
            price += rc_bit_1_price(
                self.probs[IS_REP0_LONG_OFF + st * POS_STATES_MAX + pos_state as usize],
            );
        } else {
            price = rc_bit_1_price(self.probs[IS_REP0_OFF + st]);
            if rep_index == 1 {
                price += rc_bit_0_price(self.probs[IS_REP1_OFF + st]);
            } else {
                price += rc_bit_1_price(self.probs[IS_REP1_OFF + st]);
                price += rc_bit_price(self.probs[IS_REP2_OFF + st], rep_index - 2);
            }
        }
        price
    }

    #[inline(always)]
    fn get_rep_price(&self, rep_index: u32, len: u32, state: u32, pos_state: u32) -> u32 {
        self.rep_len_encoder.price(len, pos_state)
            + self.get_pure_rep_price(rep_index, state, pos_state)
    }

    #[inline(always)]
    fn get_dist_len_price(&self, dist: u32, len: u32, pos_state: u32) -> u32 {
        let dist_state = get_dist_state(len);
        let mut price;
        if (dist as usize) < FULL_DISTANCES {
            price = self.dist_prices[dist_state][dist as usize];
        } else {
            let dist_slot = get_dist_slot_2(dist);
            price = self.dist_slot_prices[dist_state][dist_slot as usize]
                + self.align_prices[(dist & ALIGN_MASK) as usize];
        }
        price += self.match_len_encoder.price(len, pos_state);
        price
    }

    // ------------------------------------------------------------------ optimal

    #[inline(always)]
    fn make_literal(o: &mut Optimal) {
        o.back_prev = u32::MAX;
        o.prev_1_is_literal = false;
    }

    #[inline(always)]
    fn make_short_rep(o: &mut Optimal) {
        o.back_prev = 0;
        o.prev_1_is_literal = false;
    }

    // C: lzma_encoder_optimum_normal.c:backward
    fn backward(&mut self, len_res: &mut u32, back_res: &mut u32, mut cur: u32) {
        self.opts_end_index = cur;
        let mut pos_mem = self.opts[cur as usize].pos_prev;
        let mut back_mem = self.opts[cur as usize].back_prev;
        loop {
            if self.opts[cur as usize].prev_1_is_literal {
                Self::make_literal(&mut self.opts[pos_mem as usize]);
                self.opts[pos_mem as usize].pos_prev = pos_mem - 1;
                if self.opts[cur as usize].prev_2 {
                    let pp2 = self.opts[cur as usize].pos_prev_2;
                    let bp2 = self.opts[cur as usize].back_prev_2;
                    self.opts[pos_mem as usize - 1].prev_1_is_literal = false;
                    self.opts[pos_mem as usize - 1].pos_prev = pp2;
                    self.opts[pos_mem as usize - 1].back_prev = bp2;
                }
            }
            let pos_prev = pos_mem;
            let back_cur = back_mem;
            back_mem = self.opts[pos_prev as usize].back_prev;
            pos_mem = self.opts[pos_prev as usize].pos_prev;
            self.opts[pos_prev as usize].back_prev = back_cur;
            self.opts[pos_prev as usize].pos_prev = cur;
            cur = pos_prev;
            if cur == 0 {
                break;
            }
        }
        self.opts_current_index = self.opts[0].pos_prev;
        *len_res = self.opts[0].pos_prev;
        *back_res = self.opts[0].back_prev;
    }

    // C: lzma_encoder_optimum_normal.c:helper1
    fn helper1(
        &mut self,
        mf: &mut Mf,
        back_res: &mut u32,
        len_res: &mut u32,
        position: u32,
    ) -> u32 {
        let nice_len = mf.nice_len;
        let (len_main, matches_count) = if mf.read_ahead == 0 {
            let mut mc = 0;
            let lm = mf.find(&mut mc, &mut self.matches);
            (lm, mc)
        } else {
            debug_assert!(mf.read_ahead == 1);
            (self.longest_match_length, self.matches_count)
        };

        let buf_avail = (mf.avail() + 1).min(MATCH_LEN_MAX);
        if buf_avail < 2 {
            *back_res = u32::MAX;
            *len_res = 1;
            return u32::MAX;
        }

        let buf = mf.read_pos as usize - 1;
        let mut rep_lens = [0u32; REPS];
        let mut rep_max_index = 0usize;
        for i in 0..REPS {
            let buf_back = buf - self.reps[i] as usize - 1;
            if not_equal_16(&mf.buffer, buf, buf_back) {
                rep_lens[i] = 0;
                continue;
            }
            rep_lens[i] = memcmplen(&mf.buffer, buf, buf_back, 2, buf_avail);
            if rep_lens[i] > rep_lens[rep_max_index] {
                rep_max_index = i;
            }
        }

        if rep_lens[rep_max_index] >= nice_len {
            *back_res = rep_max_index as u32;
            *len_res = rep_lens[rep_max_index];
            mf.skip_n(*len_res - 1);
            return u32::MAX;
        }

        if len_main >= nice_len {
            *back_res = self.matches[matches_count as usize - 1].dist + REPS as u32;
            *len_res = len_main;
            mf.skip_n(len_main - 1);
            return u32::MAX;
        }

        let current_byte = mf.buffer[buf];
        let match_byte = mf.buffer[buf - self.reps[0] as usize - 1];

        if len_main < 2 && current_byte != match_byte && rep_lens[rep_max_index] < 2 {
            *back_res = u32::MAX;
            *len_res = 1;
            return u32::MAX;
        }

        self.opts[0].state = self.state;
        let pos_state = position & self.pos_mask;
        let st = self.state as usize;

        self.opts[1].price =
            rc_bit_0_price(self.probs[IS_MATCH_OFF + st * POS_STATES_MAX + pos_state as usize])
                + self.get_literal_price(
                    position,
                    mf.buffer[buf - 1],
                    !is_literal_state(self.state),
                    match_byte as u32,
                    current_byte as u32,
                );
        Self::make_literal(&mut self.opts[1]);

        let match_price =
            rc_bit_1_price(self.probs[IS_MATCH_OFF + st * POS_STATES_MAX + pos_state as usize]);
        let rep_match_price = match_price + rc_bit_1_price(self.probs[IS_REP_OFF + st]);

        if match_byte == current_byte {
            let short_rep_price = rep_match_price + self.get_short_rep_price(self.state, pos_state);
            if short_rep_price < self.opts[1].price {
                self.opts[1].price = short_rep_price;
                Self::make_short_rep(&mut self.opts[1]);
            }
        }

        let len_end = len_main.max(rep_lens[rep_max_index]);
        if len_end < 2 {
            *back_res = self.opts[1].back_prev;
            *len_res = 1;
            return u32::MAX;
        }

        self.opts[1].pos_prev = 0;
        for i in 0..REPS {
            self.opts[0].backs[i] = self.reps[i];
        }

        let mut len = len_end;
        loop {
            self.opts[len as usize].price = RC_INFINITY_PRICE;
            len -= 1;
            if len < 2 {
                break;
            }
        }

        for (i, &rl) in rep_lens.iter().enumerate().take(REPS) {
            let mut rep_len = rl;
            if rep_len < 2 {
                continue;
            }
            let price = rep_match_price + self.get_pure_rep_price(i as u32, self.state, pos_state);
            loop {
                let cur_and_len_price = price + self.rep_len_encoder.price(rep_len, pos_state);
                if cur_and_len_price < self.opts[rep_len as usize].price {
                    let o = &mut self.opts[rep_len as usize];
                    o.price = cur_and_len_price;
                    o.pos_prev = 0;
                    o.back_prev = i as u32;
                    o.prev_1_is_literal = false;
                }
                rep_len -= 1;
                if rep_len < 2 {
                    break;
                }
            }
        }

        let normal_match_price = match_price + rc_bit_0_price(self.probs[IS_REP_OFF + st]);
        let mut len = if rep_lens[0] >= 2 { rep_lens[0] + 1 } else { 2 };
        if len <= len_main {
            let mut i = 0usize;
            while len > self.matches[i].len {
                i += 1;
            }
            loop {
                let dist = self.matches[i].dist;
                let cur_and_len_price =
                    normal_match_price + self.get_dist_len_price(dist, len, pos_state);
                if cur_and_len_price < self.opts[len as usize].price {
                    let o = &mut self.opts[len as usize];
                    o.price = cur_and_len_price;
                    o.pos_prev = 0;
                    o.back_prev = dist + REPS as u32;
                    o.prev_1_is_literal = false;
                }
                if len == self.matches[i].len {
                    i += 1;
                    if i == matches_count as usize {
                        break;
                    }
                }
                len += 1;
            }
        }
        len_end
    }

    // C: lzma_encoder_optimum_normal.c:helper2
    #[allow(clippy::too_many_arguments)]
    fn helper2(
        &mut self,
        mf: &Mf,
        reps: &mut [u32; REPS],
        buf: usize,
        mut len_end: u32,
        position: u32,
        cur: u32,
        nice_len: u32,
        buf_avail_full: u32,
    ) -> u32 {
        let mut matches_count = self.matches_count;
        let mut new_len = self.longest_match_length;
        let mut pos_prev = self.opts[cur as usize].pos_prev;
        let mut state: u32;
        let b = &mf.buffer;

        if self.opts[cur as usize].prev_1_is_literal {
            pos_prev -= 1;
            if self.opts[cur as usize].prev_2 {
                state = self.opts[self.opts[cur as usize].pos_prev_2 as usize].state;
                if self.opts[cur as usize].back_prev_2 < REPS as u32 {
                    state = update_long_rep(state);
                } else {
                    state = update_match(state);
                }
            } else {
                state = self.opts[pos_prev as usize].state;
            }
            state = update_literal(state);
        } else {
            state = self.opts[pos_prev as usize].state;
        }

        if pos_prev == cur - 1 {
            if self.opts[cur as usize].back_prev == 0 {
                state = update_short_rep(state);
            } else {
                state = update_literal(state);
            }
        } else {
            let pos;
            if self.opts[cur as usize].prev_1_is_literal && self.opts[cur as usize].prev_2 {
                pos_prev = self.opts[cur as usize].pos_prev_2;
                pos = self.opts[cur as usize].back_prev_2;
                state = update_long_rep(state);
            } else {
                pos = self.opts[cur as usize].back_prev;
                if pos < REPS as u32 {
                    state = update_long_rep(state);
                } else {
                    state = update_match(state);
                }
            }
            if pos < REPS as u32 {
                reps[0] = self.opts[pos_prev as usize].backs[pos as usize];
                let mut i = 1usize;
                while i <= pos as usize {
                    reps[i] = self.opts[pos_prev as usize].backs[i - 1];
                    i += 1;
                }
                while i < REPS {
                    reps[i] = self.opts[pos_prev as usize].backs[i];
                    i += 1;
                }
            } else {
                reps[0] = pos - REPS as u32;
                reps[1..REPS].copy_from_slice(&self.opts[pos_prev as usize].backs[..REPS - 1]);
            }
        }

        self.opts[cur as usize].state = state;
        self.opts[cur as usize].backs[..REPS].copy_from_slice(&reps[..REPS]);

        let cur_price = self.opts[cur as usize].price;
        let current_byte = b[buf];
        let match_byte = b[buf - reps[0] as usize - 1];
        let pos_state = position & self.pos_mask;
        let st = state as usize;

        let cur_and_1_price = cur_price
            + rc_bit_0_price(self.probs[IS_MATCH_OFF + st * POS_STATES_MAX + pos_state as usize])
            + self.get_literal_price(
                position,
                b[buf - 1],
                !is_literal_state(state),
                match_byte as u32,
                current_byte as u32,
            );

        let mut next_is_literal = false;
        let cur1 = cur as usize + 1;
        if cur_and_1_price < self.opts[cur1].price {
            self.opts[cur1].price = cur_and_1_price;
            self.opts[cur1].pos_prev = cur;
            Self::make_literal(&mut self.opts[cur1]);
            next_is_literal = true;
        }

        let match_price = cur_price
            + rc_bit_1_price(self.probs[IS_MATCH_OFF + st * POS_STATES_MAX + pos_state as usize]);
        let rep_match_price = match_price + rc_bit_1_price(self.probs[IS_REP_OFF + st]);

        if match_byte == current_byte
            && !(self.opts[cur1].pos_prev < cur && self.opts[cur1].back_prev == 0)
        {
            let short_rep_price = rep_match_price + self.get_short_rep_price(state, pos_state);
            if short_rep_price <= self.opts[cur1].price {
                self.opts[cur1].price = short_rep_price;
                self.opts[cur1].pos_prev = cur;
                Self::make_short_rep(&mut self.opts[cur1]);
                next_is_literal = true;
            }
        }

        if buf_avail_full < 2 {
            return len_end;
        }

        let buf_avail = buf_avail_full.min(nice_len);

        if !next_is_literal && match_byte != current_byte {
            // try literal + rep0
            let buf_back = buf - reps[0] as usize - 1;
            let limit = buf_avail_full.min(nice_len + 1);
            let len_test = memcmplen(b, buf, buf_back, 1, limit) - 1;
            if len_test >= 2 {
                let mut state_2 = state;
                state_2 = update_literal(state_2);
                let pos_state_next = (position.wrapping_add(1)) & self.pos_mask;
                let s2 = state_2 as usize;
                let next_rep_match_price = cur_and_1_price
                    + rc_bit_1_price(
                        self.probs[IS_MATCH_OFF + s2 * POS_STATES_MAX + pos_state_next as usize],
                    )
                    + rc_bit_1_price(self.probs[IS_REP_OFF + s2]);
                let offset = cur + 1 + len_test;
                while len_end < offset {
                    len_end += 1;
                    self.opts[len_end as usize].price = RC_INFINITY_PRICE;
                }
                let cur_and_len_price =
                    next_rep_match_price + self.get_rep_price(0, len_test, state_2, pos_state_next);
                if cur_and_len_price < self.opts[offset as usize].price {
                    let o = &mut self.opts[offset as usize];
                    o.price = cur_and_len_price;
                    o.pos_prev = cur + 1;
                    o.back_prev = 0;
                    o.prev_1_is_literal = true;
                    o.prev_2 = false;
                }
            }
        }

        let mut start_len = 2u32;
        for rep_index in 0..REPS as u32 {
            let buf_back = buf - reps[rep_index as usize] as usize - 1;
            if not_equal_16(b, buf, buf_back) {
                continue;
            }
            let mut len_test = memcmplen(b, buf, buf_back, 2, buf_avail);
            while len_end < cur + len_test {
                len_end += 1;
                self.opts[len_end as usize].price = RC_INFINITY_PRICE;
            }
            let len_test_temp = len_test;
            let price = rep_match_price + self.get_pure_rep_price(rep_index, state, pos_state);
            loop {
                let cur_and_len_price = price + self.rep_len_encoder.price(len_test, pos_state);
                let idx = (cur + len_test) as usize;
                if cur_and_len_price < self.opts[idx].price {
                    let o = &mut self.opts[idx];
                    o.price = cur_and_len_price;
                    o.pos_prev = cur;
                    o.back_prev = rep_index;
                    o.prev_1_is_literal = false;
                }
                len_test -= 1;
                if len_test < 2 {
                    break;
                }
            }
            len_test = len_test_temp;
            if rep_index == 0 {
                start_len = len_test + 1;
            }

            let mut len_test_2 = len_test + 1;
            let limit = buf_avail_full.min(len_test_2 + nice_len);
            if len_test_2 < limit {
                len_test_2 = memcmplen(b, buf, buf_back, len_test_2, limit);
            }
            len_test_2 -= len_test + 1;

            if len_test_2 >= 2 {
                let mut state_2 = state;
                state_2 = update_long_rep(state_2);
                let mut pos_state_next = (position.wrapping_add(len_test)) & self.pos_mask;
                let s2 = state_2 as usize;
                let cur_and_len_literal_price = price
                    + self.rep_len_encoder.price(len_test, pos_state)
                    + rc_bit_0_price(
                        self.probs[IS_MATCH_OFF + s2 * POS_STATES_MAX + pos_state_next as usize],
                    )
                    + self.get_literal_price(
                        position.wrapping_add(len_test),
                        b[buf + len_test as usize - 1],
                        true,
                        b[buf_back + len_test as usize] as u32,
                        b[buf + len_test as usize] as u32,
                    );
                state_2 = update_literal(state_2);
                let s2 = state_2 as usize;
                pos_state_next = (position.wrapping_add(len_test).wrapping_add(1)) & self.pos_mask;
                let next_rep_match_price = cur_and_len_literal_price
                    + rc_bit_1_price(
                        self.probs[IS_MATCH_OFF + s2 * POS_STATES_MAX + pos_state_next as usize],
                    )
                    + rc_bit_1_price(self.probs[IS_REP_OFF + s2]);
                let offset = cur + len_test + 1 + len_test_2;
                while len_end < offset {
                    len_end += 1;
                    self.opts[len_end as usize].price = RC_INFINITY_PRICE;
                }
                let cur_and_len_price = next_rep_match_price
                    + self.get_rep_price(0, len_test_2, state_2, pos_state_next);
                if cur_and_len_price < self.opts[offset as usize].price {
                    let o = &mut self.opts[offset as usize];
                    o.price = cur_and_len_price;
                    o.pos_prev = cur + len_test + 1;
                    o.back_prev = 0;
                    o.prev_1_is_literal = true;
                    o.prev_2 = true;
                    o.pos_prev_2 = cur;
                    o.back_prev_2 = rep_index;
                }
            }
        }

        if new_len > buf_avail {
            new_len = buf_avail;
            matches_count = 0;
            while new_len > self.matches[matches_count as usize].len {
                matches_count += 1;
            }
            self.matches[matches_count as usize].len = new_len;
            matches_count += 1;
        }

        if new_len >= start_len {
            let normal_match_price = match_price + rc_bit_0_price(self.probs[IS_REP_OFF + st]);
            while len_end < cur + new_len {
                len_end += 1;
                self.opts[len_end as usize].price = RC_INFINITY_PRICE;
            }
            let mut i = 0usize;
            while start_len > self.matches[i].len {
                i += 1;
            }
            let mut len_test = start_len;
            loop {
                let cur_back = self.matches[i].dist;
                let mut cur_and_len_price =
                    normal_match_price + self.get_dist_len_price(cur_back, len_test, pos_state);
                let idx = (cur + len_test) as usize;
                if cur_and_len_price < self.opts[idx].price {
                    let o = &mut self.opts[idx];
                    o.price = cur_and_len_price;
                    o.pos_prev = cur;
                    o.back_prev = cur_back + REPS as u32;
                    o.prev_1_is_literal = false;
                }

                if len_test == self.matches[i].len {
                    // Try Match + Literal + Rep0
                    let buf_back = buf - cur_back as usize - 1;
                    let mut len_test_2 = len_test + 1;
                    let limit = buf_avail_full.min(len_test_2 + nice_len);
                    if len_test_2 < limit {
                        len_test_2 = memcmplen(b, buf, buf_back, len_test_2, limit);
                    }
                    len_test_2 -= len_test + 1;

                    if len_test_2 >= 2 {
                        let mut state_2 = state;
                        state_2 = update_match(state_2);
                        let mut pos_state_next = (position.wrapping_add(len_test)) & self.pos_mask;
                        let s2 = state_2 as usize;
                        let cur_and_len_literal_price = cur_and_len_price
                            + rc_bit_0_price(
                                self.probs
                                    [IS_MATCH_OFF + s2 * POS_STATES_MAX + pos_state_next as usize],
                            )
                            + self.get_literal_price(
                                position.wrapping_add(len_test),
                                b[buf + len_test as usize - 1],
                                true,
                                b[buf_back + len_test as usize] as u32,
                                b[buf + len_test as usize] as u32,
                            );
                        state_2 = update_literal(state_2);
                        let s2 = state_2 as usize;
                        pos_state_next = (pos_state_next + 1) & self.pos_mask;
                        let next_rep_match_price = cur_and_len_literal_price
                            + rc_bit_1_price(
                                self.probs
                                    [IS_MATCH_OFF + s2 * POS_STATES_MAX + pos_state_next as usize],
                            )
                            + rc_bit_1_price(self.probs[IS_REP_OFF + s2]);
                        let offset = cur + len_test + 1 + len_test_2;
                        while len_end < offset {
                            len_end += 1;
                            self.opts[len_end as usize].price = RC_INFINITY_PRICE;
                        }
                        cur_and_len_price = next_rep_match_price
                            + self.get_rep_price(0, len_test_2, state_2, pos_state_next);
                        if cur_and_len_price < self.opts[offset as usize].price {
                            let o = &mut self.opts[offset as usize];
                            o.price = cur_and_len_price;
                            o.pos_prev = cur + len_test + 1;
                            o.back_prev = 0;
                            o.prev_1_is_literal = true;
                            o.prev_2 = true;
                            o.pos_prev_2 = cur;
                            o.back_prev_2 = cur_back + REPS as u32;
                        }
                    }

                    i += 1;
                    if i == matches_count as usize {
                        break;
                    }
                }
                len_test += 1;
            }
        }
        len_end
    }

    // C: lzma_encoder_optimum_normal.c:lzma_lzma_optimum_normal
    pub(super) fn optimum_normal(
        &mut self,
        mf: &mut Mf,
        back_res: &mut u32,
        len_res: &mut u32,
        position: u32,
    ) {
        if self.opts_end_index != self.opts_current_index {
            debug_assert!(mf.read_ahead > 0);
            let c = self.opts_current_index as usize;
            *len_res = self.opts[c].pos_prev - self.opts_current_index;
            *back_res = self.opts[c].back_prev;
            self.opts_current_index = self.opts[c].pos_prev;
            return;
        }

        if mf.read_ahead == 0 {
            if self.match_price_count >= (1 << 7) {
                self.fill_dist_prices();
            }
            if self.align_price_count >= ALIGN_SIZE as u32 {
                self.fill_align_prices();
            }
        }

        let mut len_end = self.helper1(mf, back_res, len_res, position);
        if len_end == u32::MAX {
            return;
        }

        let mut reps = self.reps;
        let mut cur = 1u32;
        while cur < len_end {
            debug_assert!((cur as usize) < OPTS);
            let mut mc = 0;
            self.longest_match_length = mf.find(&mut mc, &mut self.matches);
            self.matches_count = mc;
            if self.longest_match_length >= mf.nice_len {
                break;
            }
            len_end = self.helper2(
                mf,
                &mut reps,
                mf.read_pos as usize - 1,
                len_end,
                position.wrapping_add(cur),
                cur,
                mf.nice_len,
                (mf.avail() + 1).min(OPTS as u32 - 1 - cur),
            );
            cur += 1;
        }
        self.backward(len_res, back_res, cur);
    }
}
