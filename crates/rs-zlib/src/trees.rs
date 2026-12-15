// Port of zlib 1.3.1 trees.c (Copyright (C) 1995-2024 Jean-loup Gailly; zlib licence, see LICENSE.zlib).
// The functions are methods of `Deflater` (the C passes `deflate_state *s`).
use crate::consts::*;
use crate::deflate::Deflater;
use crate::zutil::*;
use std::sync::OnceLock;

pub(crate) const LENGTH_CODES: usize = 29;
pub(crate) const LITERALS: usize = 256;
pub(crate) const L_CODES: usize = LITERALS + 1 + LENGTH_CODES;
pub(crate) const D_CODES: usize = 30;
pub(crate) const BL_CODES: usize = 19;
pub(crate) const HEAP_SIZE: usize = 2 * L_CODES + 1;
pub(crate) const MAX_BITS: usize = 15;
pub(crate) const BUF_SIZE: i32 = 16;
const MAX_BL_BITS: usize = 7;
const END_BLOCK: usize = 256;
const REP_3_6: usize = 16;
const REPZ_3_10: usize = 17;
const REPZ_11_138: usize = 18;
const DIST_CODE_LEN: usize = 512;

/// C: `ct_data`, two unions of two `ush`: `fc` is Freq or Code, `dl` is Dad or Len.
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct CtData {
    pub fc: u16,
    pub dl: u16,
}

// extra bits for each length code
static EXTRA_LBITS: [i32; LENGTH_CODES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
// extra bits for each distance code
static EXTRA_DBITS: [i32; D_CODES] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
// extra bits for each bit length code
static EXTRA_BLBITS: [i32; BL_CODES] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];
static BL_ORDER: [u8; BL_CODES] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// The tables the C has in trees.h (here generated as `tr_static_init` does under GEN_TREES_H).
pub(crate) struct Statics {
    pub static_ltree: [CtData; L_CODES + 2],
    pub static_dtree: [CtData; D_CODES],
    pub dist_code: [u8; DIST_CODE_LEN],
    pub length_code: [u8; MAX_MATCH - MIN_MATCH + 1],
    pub base_length: [i32; LENGTH_CODES],
    pub base_dist: [i32; D_CODES],
}

// C: trees.c:bi_reverse
fn bi_reverse(mut code: u32, mut len: i32) -> u32 {
    let mut res = 0u32;
    loop {
        res |= code & 1;
        code >>= 1;
        res <<= 1;
        len -= 1;
        if len <= 0 {
            break;
        }
    }
    res >> 1
}

// C: trees.c:gen_codes
fn gen_codes(tree: &mut [CtData], max_code: i32, bl_count: &[u16; MAX_BITS + 1]) {
    let mut next_code = [0u16; MAX_BITS + 1];
    let mut code = 0u32;
    for bits in 1..=MAX_BITS {
        code = (code + bl_count[bits - 1] as u32) << 1;
        next_code[bits] = code as u16;
    }
    let mut n = 0i32;
    while n <= max_code {
        let len = tree[n as usize].dl as usize;
        if len != 0 {
            tree[n as usize].fc = bi_reverse(next_code[len] as u32, len as i32) as u16;
            next_code[len] = next_code[len].wrapping_add(1);
        }
        n += 1;
    }
}

// C: trees.c:tr_static_init
fn tr_static_init() -> Statics {
    let mut st = Statics {
        static_ltree: [CtData::default(); L_CODES + 2],
        static_dtree: [CtData::default(); D_CODES],
        dist_code: [0; DIST_CODE_LEN],
        length_code: [0; MAX_MATCH - MIN_MATCH + 1],
        base_length: [0; LENGTH_CODES],
        base_dist: [0; D_CODES],
    };
    // Initialize the mapping length (0..255) -> length code (0..28)
    let mut length = 0usize;
    let mut code = 0usize;
    while code < LENGTH_CODES - 1 {
        st.base_length[code] = length as i32;
        for _ in 0..(1 << EXTRA_LBITS[code]) {
            st.length_code[length] = code as u8;
            length += 1;
        }
        code += 1;
    }
    // length 255 (match length 258) can be represented in two different ways: code 284 + 5 bits or code 285
    st.length_code[length - 1] = code as u8;
    // Initialize the mapping dist (0..32K) -> dist code (0..29)
    let mut dist = 0usize;
    code = 0;
    while code < 16 {
        st.base_dist[code] = dist as i32;
        for _ in 0..(1 << EXTRA_DBITS[code]) {
            st.dist_code[dist] = code as u8;
            dist += 1;
        }
        code += 1;
    }
    dist >>= 7; // from now on, all distances are divided by 128
    while code < D_CODES {
        st.base_dist[code] = (dist << 7) as i32;
        for _ in 0..(1 << (EXTRA_DBITS[code] - 7)) {
            st.dist_code[256 + dist] = code as u8;
            dist += 1;
        }
        code += 1;
    }
    // Construct the codes of the static literal tree
    let mut bl_count = [0u16; MAX_BITS + 1];
    let mut n = 0usize;
    while n <= 143 {
        st.static_ltree[n].dl = 8;
        n += 1;
        bl_count[8] += 1;
    }
    while n <= 255 {
        st.static_ltree[n].dl = 9;
        n += 1;
        bl_count[9] += 1;
    }
    while n <= 279 {
        st.static_ltree[n].dl = 7;
        n += 1;
        bl_count[7] += 1;
    }
    while n <= 287 {
        st.static_ltree[n].dl = 8;
        n += 1;
        bl_count[8] += 1;
    }
    gen_codes(&mut st.static_ltree, (L_CODES + 1) as i32, &bl_count);
    // The static distance tree is trivial:
    for n in 0..D_CODES {
        st.static_dtree[n].dl = 5;
        st.static_dtree[n].fc = bi_reverse(n as u32, 5) as u16;
    }
    st
}

pub(crate) fn statics() -> &'static Statics {
    static S: OnceLock<Statics> = OnceLock::new();
    S.get_or_init(tr_static_init)
}

/// C: deflate.h:d_code
#[inline]
pub(crate) fn d_code(st: &Statics, dist: u32) -> usize {
    if dist < 256 {
        st.dist_code[dist as usize] as usize
    } else {
        st.dist_code[256 + (dist >> 7) as usize] as usize
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tree {
    L,
    D,
    Bl,
}

const SMALLEST: usize = 1;

impl Deflater {
    // C: trees.c:put_short
    #[inline]
    fn put_short(&mut self, w: u16) {
        self.put_byte((w & 0xff) as u8);
        self.put_byte((w >> 8) as u8);
    }

    // C: trees.c:send_bits
    #[inline]
    fn send_bits(&mut self, value: i32, length: i32) {
        if self.bi_valid > BUF_SIZE - length {
            let val = value as u16 as u32;
            self.bi_buf |= (val << self.bi_valid) as u16;
            let b = self.bi_buf;
            self.put_short(b);
            self.bi_buf = (val >> (BUF_SIZE - self.bi_valid)) as u16;
            self.bi_valid += length - BUF_SIZE;
        } else {
            self.bi_buf |= ((value as u16 as u32) << self.bi_valid) as u16;
            self.bi_valid += length;
        }
    }

    // C: trees.c:bi_flush
    fn bi_flush(&mut self) {
        if self.bi_valid == 16 {
            let b = self.bi_buf;
            self.put_short(b);
            self.bi_buf = 0;
            self.bi_valid = 0;
        } else if self.bi_valid >= 8 {
            let b = self.bi_buf as u8;
            self.put_byte(b);
            self.bi_buf >>= 8;
            self.bi_valid -= 8;
        }
    }

    // C: trees.c:bi_windup
    fn bi_windup(&mut self) {
        if self.bi_valid > 8 {
            let b = self.bi_buf;
            self.put_short(b);
        } else if self.bi_valid > 0 {
            let b = self.bi_buf as u8;
            self.put_byte(b);
        }
        self.bi_buf = 0;
        self.bi_valid = 0;
    }

    // C: trees.c:init_block
    fn init_block(&mut self) {
        for n in 0..L_CODES {
            self.dyn_ltree[n].fc = 0;
        }
        for n in 0..D_CODES {
            self.dyn_dtree[n].fc = 0;
        }
        for n in 0..BL_CODES {
            self.bl_tree[n].fc = 0;
        }
        self.dyn_ltree[END_BLOCK].fc = 1;
        self.opt_len = 0;
        self.static_len = 0;
        self.sym_next = 0;
        self.matches = 0;
    }

    // C: trees.c:_tr_init
    pub(crate) fn tr_init(&mut self) {
        let _ = statics();
        self.bi_buf = 0;
        self.bi_valid = 0;
        self.init_block();
    }

    // C: trees.c:pqdownheap
    fn pqdownheap(&mut self, tree: &[CtData], mut k: usize) {
        let v = self.heap[k];
        let mut j = k << 1; // left son of k
        let smaller = |n: i32, m: i32, depth: &[u8; HEAP_SIZE]| {
            let (n, m) = (n as usize, m as usize);
            tree[n].fc < tree[m].fc || (tree[n].fc == tree[m].fc && depth[n] <= depth[m])
        };
        while j as i32 <= self.heap_len {
            // Set j to the smallest of the two sons:
            if (j as i32) < self.heap_len && smaller(self.heap[j + 1], self.heap[j], &self.depth) {
                j += 1;
            }
            // Exit if v is smaller than both sons
            if smaller(v, self.heap[j], &self.depth) {
                break;
            }
            // Exchange v with the smallest son
            self.heap[k] = self.heap[j];
            k = j;
            j <<= 1;
        }
        self.heap[k] = v;
    }

    fn tree_ref(&mut self, which: Tree) -> &mut Vec<CtData> {
        match which {
            Tree::L => &mut self.dyn_ltree,
            Tree::D => &mut self.dyn_dtree,
            Tree::Bl => &mut self.bl_tree,
        }
    }

    // C: trees.c:gen_bitlen
    fn gen_bitlen(&mut self, tree: &mut [CtData], which: Tree, max_code: i32) {
        let st = statics();
        let (stree, extra, base, max_length): (Option<&[CtData]>, &[i32], usize, i32) = match which
        {
            Tree::L => (
                Some(&st.static_ltree[..]),
                &EXTRA_LBITS[..],
                LITERALS + 1,
                MAX_BITS as i32,
            ),
            Tree::D => (
                Some(&st.static_dtree[..]),
                &EXTRA_DBITS[..],
                0,
                MAX_BITS as i32,
            ),
            Tree::Bl => (None, &EXTRA_BLBITS[..], 0, MAX_BL_BITS as i32),
        };
        let mut overflow = 0i32;
        for b in self.bl_count.iter_mut() {
            *b = 0;
        }
        // In a first pass, compute the optimal bit lengths (which may overflow in the case of the bit length tree).
        tree[self.heap[self.heap_max as usize] as usize].dl = 0; // root of the heap
        let mut h = self.heap_max as usize + 1;
        while h < HEAP_SIZE {
            let n = self.heap[h] as usize;
            let mut bits = tree[tree[n].dl as usize].dl as i32 + 1;
            if bits > max_length {
                bits = max_length;
                overflow += 1;
            }
            tree[n].dl = bits as u16;
            // We overwrite tree[n].Dad which is no longer needed
            if n as i32 > max_code {
                h += 1;
                continue; // not a leaf node
            }
            self.bl_count[bits as usize] += 1;
            let mut xbits = 0;
            if n >= base {
                xbits = extra[n - base];
            }
            let f = tree[n].fc;
            self.opt_len = self
                .opt_len
                .wrapping_add(f as u64 * (bits + xbits) as u32 as u64);
            if let Some(stree) = stree {
                self.static_len = self
                    .static_len
                    .wrapping_add(f as u64 * (stree[n].dl as i32 + xbits) as u32 as u64);
            }
            h += 1;
        }
        if overflow == 0 {
            return;
        }
        // Find the first bit length which could increase:
        loop {
            let mut bits = max_length - 1;
            while self.bl_count[bits as usize] == 0 {
                bits -= 1;
            }
            self.bl_count[bits as usize] -= 1; // move one leaf down the tree
            self.bl_count[bits as usize + 1] += 2; // move one overflow item as its brother
            self.bl_count[max_length as usize] -= 1;
            overflow -= 2;
            if overflow <= 0 {
                break;
            }
        }
        // Now recompute all bit lengths, scanning in increasing frequency. h is still equal to HEAP_SIZE.
        let mut bits = max_length;
        while bits != 0 {
            let mut n = self.bl_count[bits as usize] as i32;
            while n != 0 {
                h -= 1;
                let m = self.heap[h] as usize;
                if m as i32 > max_code {
                    continue;
                }
                if tree[m].dl as u32 != bits as u32 {
                    self.opt_len = self.opt_len.wrapping_add(
                        ((bits as u64).wrapping_sub(tree[m].dl as u64))
                            .wrapping_mul(tree[m].fc as u64),
                    );
                    tree[m].dl = bits as u16;
                }
                n -= 1;
            }
            bits -= 1;
        }
    }

    // C: trees.c:build_tree. Returns max_code (stored in the tree_desc).
    fn build_tree(&mut self, which: Tree) -> i32 {
        let mut tree = std::mem::take(self.tree_ref(which));
        let st = statics();
        let (stree, elems): (Option<&[CtData]>, usize) = match which {
            Tree::L => (Some(&st.static_ltree[..]), L_CODES),
            Tree::D => (Some(&st.static_dtree[..]), D_CODES),
            Tree::Bl => (None, BL_CODES),
        };
        let mut max_code: i32 = -1;
        self.heap_len = 0;
        self.heap_max = HEAP_SIZE as i32;
        for n in 0..elems {
            if tree[n].fc != 0 {
                self.heap_len += 1;
                max_code = n as i32;
                self.heap[self.heap_len as usize] = max_code;
                self.depth[n] = 0;
            } else {
                tree[n].dl = 0;
            }
        }
        // force at least two codes of non zero frequency
        while self.heap_len < 2 {
            let node = if max_code < 2 {
                max_code += 1;
                max_code
            } else {
                0
            };
            self.heap_len += 1;
            self.heap[self.heap_len as usize] = node;
            tree[node as usize].fc = 1;
            self.depth[node as usize] = 0;
            self.opt_len = self.opt_len.wrapping_sub(1);
            if let Some(stree) = stree {
                self.static_len = self.static_len.wrapping_sub(stree[node as usize].dl as u64);
            }
        }
        // The elements heap[heap_len/2 + 1 .. heap_len] are leaves of the tree, establish sub-heaps of increasing
        // lengths:
        let mut n = self.heap_len / 2;
        while n >= 1 {
            self.pqdownheap(&tree, n as usize);
            n -= 1;
        }
        // Construct the Huffman tree by repeatedly combining the least two frequent nodes.
        let mut node = elems;
        loop {
            // pqremove(s, tree, n)
            let n = self.heap[SMALLEST];
            self.heap[SMALLEST] = self.heap[self.heap_len as usize];
            self.heap_len -= 1;
            self.pqdownheap(&tree, SMALLEST);
            let m = self.heap[SMALLEST]; // m = node of next least frequency
            self.heap_max -= 1;
            self.heap[self.heap_max as usize] = n; // keep the nodes sorted by frequency
            self.heap_max -= 1;
            self.heap[self.heap_max as usize] = m;
            // Create a new node father of n and m
            let (nu, mu) = (n as usize, m as usize);
            tree[node].fc = tree[nu].fc.wrapping_add(tree[mu].fc);
            self.depth[node] = (if self.depth[nu] >= self.depth[mu] {
                self.depth[nu]
            } else {
                self.depth[mu]
            }) + 1;
            tree[nu].dl = node as u16;
            tree[mu].dl = node as u16;
            // and insert the new node in the heap
            self.heap[SMALLEST] = node as i32;
            node += 1;
            self.pqdownheap(&tree, SMALLEST);
            if self.heap_len < 2 {
                break;
            }
        }
        self.heap_max -= 1;
        self.heap[self.heap_max as usize] = self.heap[SMALLEST];
        // generate the bit lengths, then the bit codes
        self.gen_bitlen(&mut tree, which, max_code);
        gen_codes(&mut tree, max_code, &self.bl_count);
        *self.tree_ref(which) = tree;
        max_code
    }

    // C: trees.c:scan_tree
    fn scan_tree(&mut self, tree: &mut [CtData], max_code: i32) {
        let mut prevlen: i32 = -1;
        let mut nextlen = tree[0].dl as i32;
        let mut count = 0;
        let mut max_count = 7;
        let mut min_count = 4;
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        }
        tree[(max_code + 1) as usize].dl = 0xffff; // guard
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = tree[(n + 1) as usize].dl as i32;
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                self.bl_tree[curlen as usize].fc =
                    self.bl_tree[curlen as usize].fc.wrapping_add(count as u16);
            } else if curlen != 0 {
                if curlen != prevlen {
                    self.bl_tree[curlen as usize].fc =
                        self.bl_tree[curlen as usize].fc.wrapping_add(1);
                }
                self.bl_tree[REP_3_6].fc = self.bl_tree[REP_3_6].fc.wrapping_add(1);
            } else if count <= 10 {
                self.bl_tree[REPZ_3_10].fc = self.bl_tree[REPZ_3_10].fc.wrapping_add(1);
            } else {
                self.bl_tree[REPZ_11_138].fc = self.bl_tree[REPZ_11_138].fc.wrapping_add(1);
            }
            count = 0;
            prevlen = curlen;
            if nextlen == 0 {
                max_count = 138;
                min_count = 3;
            } else if curlen == nextlen {
                max_count = 6;
                min_count = 3;
            } else {
                max_count = 7;
                min_count = 4;
            }
        }
    }

    // C: trees.c:send_code with the bl_tree
    #[inline]
    fn send_bl_code(&mut self, c: usize) {
        let (code, len) = (self.bl_tree[c].fc, self.bl_tree[c].dl);
        self.send_bits(code as i32, len as i32);
    }

    // C: trees.c:send_tree
    fn send_tree(&mut self, tree: &[CtData], max_code: i32) {
        let mut prevlen: i32 = -1;
        let mut nextlen = tree[0].dl as i32;
        let mut count = 0;
        let mut max_count = 7;
        let mut min_count = 4;
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        }
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = tree[(n + 1) as usize].dl as i32;
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                loop {
                    self.send_bl_code(curlen as usize);
                    count -= 1;
                    if count == 0 {
                        break;
                    }
                }
            } else if curlen != 0 {
                if curlen != prevlen {
                    self.send_bl_code(curlen as usize);
                    count -= 1;
                }
                self.send_bl_code(REP_3_6);
                self.send_bits(count - 3, 2);
            } else if count <= 10 {
                self.send_bl_code(REPZ_3_10);
                self.send_bits(count - 3, 3);
            } else {
                self.send_bl_code(REPZ_11_138);
                self.send_bits(count - 11, 7);
            }
            count = 0;
            prevlen = curlen;
            if nextlen == 0 {
                max_count = 138;
                min_count = 3;
            } else if curlen == nextlen {
                max_count = 6;
                min_count = 3;
            } else {
                max_count = 7;
                min_count = 4;
            }
        }
    }

    // C: trees.c:build_bl_tree
    fn build_bl_tree(&mut self) -> i32 {
        // Determine the bit length frequencies for literal and distance trees
        let mut lt = std::mem::take(&mut self.dyn_ltree);
        self.scan_tree(&mut lt, self.l_max_code);
        self.dyn_ltree = lt;
        let mut dt = std::mem::take(&mut self.dyn_dtree);
        self.scan_tree(&mut dt, self.d_max_code);
        self.dyn_dtree = dt;
        // Build the bit length tree:
        self.bl_max_code = self.build_tree(Tree::Bl);
        // Determine the number of bit length codes to send (at least 4).
        let mut max_blindex = BL_CODES as i32 - 1;
        while max_blindex >= 3 {
            if self.bl_tree[BL_ORDER[max_blindex as usize] as usize].dl != 0 {
                break;
            }
            max_blindex -= 1;
        }
        // Update opt_len to include the bit length tree and counts
        self.opt_len = self
            .opt_len
            .wrapping_add(3 * (max_blindex as u64 + 1) + 5 + 5 + 4);
        max_blindex
    }

    // C: trees.c:send_all_trees
    fn send_all_trees(&mut self, lcodes: i32, dcodes: i32, blcodes: i32) {
        self.send_bits(lcodes - 257, 5); // not +255 as stated in appnote.txt
        self.send_bits(dcodes - 1, 5);
        self.send_bits(blcodes - 4, 4); // not -3 as stated in appnote.txt
        for rank in 0..blcodes as usize {
            let l = self.bl_tree[BL_ORDER[rank] as usize].dl;
            self.send_bits(l as i32, 3);
        }
        let lt = std::mem::take(&mut self.dyn_ltree);
        self.send_tree(&lt, lcodes - 1); // literal tree
        self.dyn_ltree = lt;
        let dt = std::mem::take(&mut self.dyn_dtree);
        self.send_tree(&dt, dcodes - 1); // distance tree
        self.dyn_dtree = dt;
    }

    // C: trees.c:_tr_stored_block. `buf` is the start of the stored data in the window (None = C NULL, len 0).
    pub(crate) fn tr_stored_block(&mut self, buf: Option<usize>, stored_len: u64, last: i32) {
        self.send_bits((STORED_BLOCK << 1) + last, 3); // send block type
        self.bi_windup(); // align on byte boundary
        self.put_short(stored_len as u16);
        self.put_short(!(stored_len as u16));
        if stored_len != 0 {
            let start = buf.unwrap_or(0);
            let p = self.pending;
            self.pending_buf[p..p + stored_len as usize]
                .copy_from_slice(&self.window[start..start + stored_len as usize]);
        }
        self.pending += stored_len as usize;
    }

    // C: trees.c:_tr_flush_bits
    pub(crate) fn tr_flush_bits(&mut self) {
        self.bi_flush();
    }

    // C: trees.c:_tr_align
    pub(crate) fn tr_align(&mut self) {
        self.send_bits(STATIC_TREES << 1, 3);
        let st = statics();
        let c = st.static_ltree[END_BLOCK];
        self.send_bits(c.fc as i32, c.dl as i32);
        self.bi_flush();
    }

    // C: trees.c:compress_block. `dynamic` selects the dynamic trees, else the static trees.
    fn compress_block(&mut self, dynamic: bool) {
        let st = statics();
        let (ltree, dtree) = if dynamic {
            (
                std::mem::take(&mut self.dyn_ltree),
                std::mem::take(&mut self.dyn_dtree),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let (lt, dt): (&[CtData], &[CtData]) = if dynamic {
            (&ltree, &dtree)
        } else {
            (&st.static_ltree[..], &st.static_dtree[..])
        };
        let mut sx = 0usize;
        if self.sym_next != 0 {
            loop {
                let base = self.sym_buf + sx;
                let mut dist = self.pending_buf[base] as u32;
                dist += (self.pending_buf[base + 1] as u32) << 8;
                let mut lc = self.pending_buf[base + 2] as i32;
                sx += 3;
                if dist == 0 {
                    self.send_bits(lt[lc as usize].fc as i32, lt[lc as usize].dl as i32);
                // a literal byte
                } else {
                    // Here, lc is the match length - MIN_MATCH
                    let code = st.length_code[lc as usize] as usize;
                    let c = lt[code + LITERALS + 1];
                    self.send_bits(c.fc as i32, c.dl as i32); // send length code
                    let extra = EXTRA_LBITS[code];
                    if extra != 0 {
                        lc -= st.base_length[code];
                        self.send_bits(lc, extra); // send the extra length bits
                    }
                    dist -= 1; // dist is now the match distance - 1
                    let code = d_code(st, dist);
                    let c = dt[code];
                    self.send_bits(c.fc as i32, c.dl as i32); // send the distance code
                    let extra = EXTRA_DBITS[code];
                    if extra != 0 {
                        dist = dist.wrapping_sub(st.base_dist[code] as u32);
                        self.send_bits(dist as i32, extra); // send the extra distance bits
                    }
                }
                if sx >= self.sym_next as usize {
                    break;
                }
            }
        }
        let c = lt[END_BLOCK];
        self.send_bits(c.fc as i32, c.dl as i32);
        if dynamic {
            self.dyn_ltree = ltree;
            self.dyn_dtree = dtree;
        }
    }

    // C: trees.c:detect_data_type
    fn detect_data_type(&self) -> i32 {
        // set bits 0..6, 14..25, and 28..31
        let mut block_mask: u64 = 0xf3ffc07f;
        for n in 0..=31 {
            if (block_mask & 1) != 0 && self.dyn_ltree[n].fc != 0 {
                return Z_BINARY;
            }
            block_mask >>= 1;
        }
        if self.dyn_ltree[9].fc != 0 || self.dyn_ltree[10].fc != 0 || self.dyn_ltree[13].fc != 0 {
            return Z_TEXT;
        }
        for n in 32..LITERALS {
            if self.dyn_ltree[n].fc != 0 {
                return Z_TEXT;
            }
        }
        Z_BINARY
    }

    // C: trees.c:_tr_flush_block. `buf` = window offset of the block start (None = C NULL).
    pub(crate) fn tr_flush_block(&mut self, buf: Option<usize>, stored_len: u64, last: i32) {
        let mut opt_lenb: u64;
        let static_lenb: u64;
        let mut max_blindex = 0;
        // Build the Huffman trees unless a stored block is forced
        if self.level > 0 {
            // Check if the file is binary or text
            if self.data_type == Z_UNKNOWN {
                self.data_type = self.detect_data_type();
            }
            // Construct the literal and distance trees
            self.l_max_code = self.build_tree(Tree::L);
            self.d_max_code = self.build_tree(Tree::D);
            // Build the bit length tree for the above two trees, and get the index in bl_order of the last bit
            // length code to send.
            max_blindex = self.build_bl_tree();
            // Determine the best encoding. Compute the block lengths in bytes.
            opt_lenb = (self.opt_len + 3 + 7) >> 3;
            static_lenb = (self.static_len + 3 + 7) >> 3;
            if static_lenb <= opt_lenb || self.strategy == Z_FIXED {
                opt_lenb = static_lenb;
            }
        } else {
            opt_lenb = stored_len + 5; // force a stored block
            static_lenb = opt_lenb;
        }
        if stored_len + 4 <= opt_lenb && buf.is_some() {
            // 4: two words for the lengths
            self.tr_stored_block(buf, stored_len, last);
        } else if static_lenb == opt_lenb {
            self.send_bits((STATIC_TREES << 1) + last, 3);
            self.compress_block(false);
        } else {
            self.send_bits((DYN_TREES << 1) + last, 3);
            self.send_all_trees(self.l_max_code + 1, self.d_max_code + 1, max_blindex + 1);
            self.compress_block(true);
        }
        // The above check is made mod 2^32, for files larger than 512 MB and uLong implemented on 32 bits.
        self.init_block();
        if last != 0 {
            self.bi_windup();
        }
    }
}
