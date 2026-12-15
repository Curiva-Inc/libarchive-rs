//! Huffman code construction (C: bzip2-1.0.8/huffman.c).

use crate::{BZ_MAX_ALPHA_SIZE, BZ_MAX_CODE_LEN};

#[inline]
fn weight_of(w: i32) -> u32 {
    (w as u32) & 0xffff_ff00
}

#[inline]
fn depth_of(w: i32) -> u32 {
    (w as u32) & 0x0000_00ff
}

#[inline]
fn add_weights(w1: i32, w2: i32) -> i32 {
    (weight_of(w1).wrapping_add(weight_of(w2)) | (1 + depth_of(w1).max(depth_of(w2)))) as i32
}

#[inline]
fn upheap(heap: &mut [i32], weight: &[i32], z: usize) {
    let mut zz = z;
    let tmp = heap[zz];
    while weight[tmp as usize] < weight[heap[zz >> 1] as usize] {
        heap[zz] = heap[zz >> 1];
        zz >>= 1;
    }
    heap[zz] = tmp;
}

#[inline]
fn downheap(heap: &mut [i32], weight: &[i32], n_heap: usize, z: usize) {
    let mut zz = z;
    let tmp = heap[zz];
    loop {
        let mut yy = zz << 1;
        if yy > n_heap {
            break;
        }
        if yy < n_heap && weight[heap[yy + 1] as usize] < weight[heap[yy] as usize] {
            yy += 1;
        }
        if weight[tmp as usize] < weight[heap[yy] as usize] {
            break;
        }
        heap[zz] = heap[yy];
        zz = yy;
    }
    heap[zz] = tmp;
}

/// C: bzip2-1.0.8/huffman.c:46 `BZ2_hbMakeCodeLengths`.
pub fn hb_make_code_lengths(len: &mut [u8], freq: &[i32], alpha_size: usize, max_len: i32) {
    let mut heap = [0i32; BZ_MAX_ALPHA_SIZE + 2];
    let mut weight = [0i32; BZ_MAX_ALPHA_SIZE * 2];
    let mut parent = [0i32; BZ_MAX_ALPHA_SIZE * 2];

    for i in 0..alpha_size {
        weight[i + 1] = (if freq[i] == 0 { 1 } else { freq[i] }).wrapping_shl(8);
    }

    loop {
        let mut n_nodes = alpha_size;
        let mut n_heap = 0usize;
        heap[0] = 0;
        weight[0] = 0;
        parent[0] = -2;

        for i in 1..=alpha_size {
            parent[i] = -1;
            n_heap += 1;
            heap[n_heap] = i as i32;
            upheap(&mut heap, &weight, n_heap);
        }

        while n_heap > 1 {
            let n1 = heap[1] as usize;
            heap[1] = heap[n_heap];
            n_heap -= 1;
            downheap(&mut heap, &weight, n_heap, 1);
            let n2 = heap[1] as usize;
            heap[1] = heap[n_heap];
            n_heap -= 1;
            downheap(&mut heap, &weight, n_heap, 1);
            n_nodes += 1;
            parent[n1] = n_nodes as i32;
            parent[n2] = n_nodes as i32;
            weight[n_nodes] = add_weights(weight[n1], weight[n2]);
            parent[n_nodes] = -1;
            n_heap += 1;
            heap[n_heap] = n_nodes as i32;
            upheap(&mut heap, &weight, n_heap);
        }

        let mut too_long = false;
        for i in 1..=alpha_size {
            let mut j = 0i32;
            let mut k = i;
            while parent[k] >= 0 {
                k = parent[k] as usize;
                j += 1;
            }
            len[i - 1] = j as u8;
            if j > max_len {
                too_long = true;
            }
        }

        if !too_long {
            break;
        }

        for w in weight.iter_mut().take(alpha_size + 1).skip(1) {
            let j = *w >> 8;
            let j = 1 + (j / 2);
            *w = j << 8;
        }
    }
}

/// C: bzip2-1.0.8/huffman.c:131 `BZ2_hbAssignCodes`.
pub fn hb_assign_codes(
    code: &mut [i32],
    length: &[u8],
    min_len: i32,
    max_len: i32,
    alpha_size: usize,
) {
    let mut vec = 0i32;
    for n in min_len..=max_len {
        for i in 0..alpha_size {
            if i32::from(length[i]) == n {
                code[i] = vec;
                vec += 1;
            }
        }
        vec <<= 1;
    }
}

/// C: bzip2-1.0.8/huffman.c:149 `BZ2_hbCreateDecodeTables`.
pub fn hb_create_decode_tables(
    limit: &mut [i32],
    base: &mut [i32],
    perm: &mut [i32],
    length: &[u8],
    min_len: i32,
    max_len: i32,
    alpha_size: usize,
) {
    let mut pp = 0usize;
    for i in min_len..=max_len {
        for j in 0..alpha_size {
            if i32::from(length[j]) == i {
                perm[pp] = j as i32;
                pp += 1;
            }
        }
    }

    for b in base.iter_mut().take(BZ_MAX_CODE_LEN) {
        *b = 0;
    }
    for i in 0..alpha_size {
        base[usize::from(length[i]) + 1] += 1;
    }

    for i in 1..BZ_MAX_CODE_LEN {
        base[i] += base[i - 1];
    }

    for l in limit.iter_mut().take(BZ_MAX_CODE_LEN) {
        *l = 0;
    }
    let mut vec = 0i32;

    for i in min_len..=max_len {
        let iu = i as usize;
        vec += base[iu + 1] - base[iu];
        limit[iu] = vec - 1;
        vec <<= 1;
    }
    for i in (min_len + 1)..=max_len {
        let iu = i as usize;
        base[iu] = ((limit[iu - 1] + 1) << 1) - base[iu];
    }
}
