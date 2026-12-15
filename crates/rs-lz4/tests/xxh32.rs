//! xxHash32: published vectors, streaming == one-shot for every split, and (indirectly, through
//! the LZ4F header/block/content checksums compared byte for byte in the frame tests) the C code.
mod common;
use common::*;
use rs_lz4::xxh32::{xxh32, Xxh32State};

#[test]
fn known_vectors() {
    assert_eq!(xxh32(b"", 0), 0x02CC_5D05);
    assert_eq!(xxh32(b"a", 0), 0x550D_7456);
    assert_eq!(xxh32(b"abc", 0), 0x32D1_53FF);
    assert_eq!(
        xxh32(b"Nobody inspects the spammish repetition", 0),
        0xE229_3B2F
    );
    assert_eq!(xxh32(b"", 0x9E37_79B1), 0x36B7_8AE7);
}

#[test]
fn streaming_equals_oneshot() {
    let mut r = Rng::new(77);
    for n in (0..200usize).chain([255, 256, 1000, 4095, 4096, 65536, 100_003]) {
        let data = random(n, n as u64);
        for seed in [0u32, 1, 0xFFFF_FFFF, r.next() as u32] {
            let one = xxh32(&data, seed);
            for _ in 0..4 {
                let mut st = Xxh32State::new(seed);
                let mut pos = 0;
                while pos < n {
                    let k = (1 + r.below(40) as usize).min(n - pos);
                    st.update(&data[pos..pos + k]);
                    pos += k;
                    let _ = st.digest(); // digest must not disturb the state
                }
                assert_eq!(st.digest(), one, "n={n} seed={seed:#x}");
            }
            let mut st = Xxh32State::new(seed);
            st.update(&data);
            assert_eq!(st.digest(), one);
            st.reset(seed);
            st.update(&data);
            assert_eq!(st.digest(), one);
        }
    }
}
