fn nest(n: usize) -> Vec<u8> {
    let mut s = String::new();
    for _ in 0..n {
        s.push_str("<a>");
    }
    for _ in 0..n {
        s.push_str("</a>");
    }
    s.into_bytes()
}
fn main() {
    for n in [256, 5000, 100_000, 1_000_000] {
        println!(
            "expat depth {n}: err={:?}",
            xml_oracle::parse(&nest(n)).error
        );
    }
    for len in [20_000_000usize, 100_000_000] {
        let mut d = b"<a b=\"".to_vec();
        d.extend(std::iter::repeat_n(b'x', len));
        d.extend(b"\"/>");
        println!("expat attr {len}: err={:?}", xml_oracle::parse(&d).error);
    }
}
