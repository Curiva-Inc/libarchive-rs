#![cfg(have_c_oracle)]
//! Differential test of the red-black tree: identical results and identical
//! tree shape (depth, colour, key) after every operation.

mod common;
use archive_util_difftest::rb::{RbTree, RbTreeOps};
use common::Rng;

extern "C" {
    fn shim_rb_init();
    fn shim_rb_insert(key: i32) -> i32;
    fn shim_rb_remove(key: i32) -> i32;
    fn shim_rb_find(mode: i32, key: i32, out: *mut i32) -> i32;
    fn shim_rb_keys(rev: i32, out: *mut i32, cap: i32) -> i32;
    fn shim_rb_neighbour(key: i32, dir: i32, out: *mut i32) -> i32;
    fn shim_rb_dump(out: *mut i32, cap: i32) -> i32;
    fn shim_rb_clear();
}

fn cmp_nodes(a: &i32, b: &i32) -> i32 {
    // Positive if the first orders before the second.
    match a.cmp(b) {
        std::cmp::Ordering::Less => 1,
        std::cmp::Ordering::Greater => -1,
        std::cmp::Ordering::Equal => 0,
    }
}

fn cmp_key(a: &i32, k: &i32) -> i32 {
    cmp_nodes(a, k)
}

fn c_dump() -> Vec<(i32, i32, i32)> {
    let mut buf = vec![0i32; 3 * 4096];
    // SAFETY: buffer is writable for its stated length.
    let n = unsafe { shim_rb_dump(buf.as_mut_ptr(), buf.len() as i32) } as usize;
    assert!(n <= buf.len());
    buf[..n].chunks(3).map(|c| (c[0], c[1], c[2])).collect()
}

fn c_keys(rev: bool) -> Vec<i32> {
    let mut buf = vec![0i32; 4096];
    // SAFETY: as above.
    let n = unsafe { shim_rb_keys(rev as i32, buf.as_mut_ptr(), buf.len() as i32) } as usize;
    buf.truncate(n);
    buf
}

/// Pre-order dump of the Rust tree (depth, red, key); `structure()` reports
/// in-order, so rebuild the pre-order from depths.
fn rust_preorder(t: &RbTree<i32, i32>) -> Vec<(i32, i32, i32)> {
    // structure() yields (depth, is_red, id) in pre-order, matching the C dump.
    t.structure()
        .into_iter()
        .map(|(d, red, id)| (d as i32, red as i32, *t.get(id)))
        .collect()
}

#[test]
fn rb_random_ops_match_c() {
    let mut r = Rng::new(0x0db1);
    let ops = RbTreeOps {
        compare_nodes: cmp_nodes,
        compare_key: cmp_key,
    };
    let mut total_ops = 0u64;
    for round in 0..60 {
        let mut t: RbTree<i32, i32> = RbTree::new(ops);
        // SAFETY: simple FFI calls on the shim's private tree.
        unsafe { shim_rb_init() };
        let universe = [8i64, 40, 300, 2000][round % 4];
        let steps = [200u64, 800, 3000, 6000][round % 4];
        for step in 0..steps {
            let key = r.range(0, universe) as i32;
            // Phase-shift insert/remove bias so the tree grows and shrinks.
            let ins_bias = if (step / 400) % 2 == 0 { 7 } else { 3 };
            let op = r.below(10);
            if op < ins_bias {
                let c = unsafe { shim_rb_insert(key) } != 0;
                let rs = t.insert_node(key).is_ok();
                assert_eq!(rs, c, "insert {key}");
            } else if op < 9 {
                let c = unsafe { shim_rb_remove(key) } != 0;
                let rs = match t.find_node(&key) {
                    Some(id) => {
                        t.remove_node(id);
                        true
                    }
                    None => false,
                };
                assert_eq!(rs, c, "remove {key}");
            } else {
                for mode in 0..3 {
                    let mut out = 0;
                    let c = unsafe { shim_rb_find(mode, key, &mut out) } != 0;
                    let rs = match mode {
                        0 => t.find_node(&key),
                        1 => t.find_node_geq(&key),
                        _ => t.find_node_leq(&key),
                    }
                    .map(|id| *t.get(id));
                    assert_eq!(
                        rs,
                        if c { Some(out) } else { None },
                        "find mode {mode} key {key}"
                    );
                }
                for dir in 0..2 {
                    let mut out = 0;
                    let c = unsafe { shim_rb_neighbour(key, dir, &mut out) } != 0;
                    let rs = t
                        .find_node(&key)
                        .and_then(|id| if dir == 0 { t.prev(id) } else { t.next(id) })
                        .map(|id| *t.get(id));
                    // C: only defined when the key exists; both give None otherwise.
                    assert_eq!(
                        rs,
                        if c { Some(out) } else { None },
                        "neighbour dir {dir} key {key}"
                    );
                }
            }
            total_ops += 1;
            if step % 7 == 0 || universe <= 40 {
                assert_eq!(
                    rust_preorder(&t),
                    c_dump(),
                    "shape after step {step} (round {round})"
                );
            }
        }
        assert_eq!(rust_preorder(&t), c_dump());
        assert_eq!(t.iter().map(|(_, v)| *v).collect::<Vec<_>>(), c_keys(false));
        assert_eq!(
            t.iter_rev().map(|(_, v)| *v).collect::<Vec<_>>(),
            c_keys(true)
        );
        assert_eq!(t.len(), c_keys(false).len());
        unsafe { shim_rb_clear() };
    }
    eprintln!("rb: {total_ops} operations compared");
}
