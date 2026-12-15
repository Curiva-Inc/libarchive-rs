mod common;
use common::*;
use zstd_oracle::safe::{compress, CParams};

#[test]
fn smoke_levels() {
    let data = gen_text(50_000, 1);
    for level in [-5, 1, 3, 9, 19] {
        let c = compress(
            &data,
            &CParams {
                level,
                ..Default::default()
            },
        );
        oneshot_compare(&c, data.len(), None).unwrap();
        let s = stream_compare(&Cfg::default(), &c, 4096, 131072, data.len()).unwrap();
        assert_eq!(s.produced, data, "level {level}");
    }
}
