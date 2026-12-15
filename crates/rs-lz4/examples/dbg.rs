fn main() {
    for n in [0usize, 1, 5, 12, 13] {
        let data = vec![0x41u8; n];
        for level in [-1, 0, 2, 3, 9, 12] {
            let bound = rs_lz4::compress_bound(n as i32) as usize;
            let mut c = vec![0u8; bound];
            eprintln!("n={n} level={level} cap={bound}");
            let rc = lz4_oracle::compress_hc(&data, &mut c, level);
            eprintln!(" -> {rc}");
        }
    }
}
