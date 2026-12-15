use charset_oracle::*;
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (from, to) = (&a[0], &a[1]);
    for h in &a[2..] {
        let bytes: Vec<u8> = (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let mut cd = Iconv::open(to, from).unwrap();
        let mut out = Vec::new();
        let (n, e) = cd.step(&bytes, &mut out);
        println!("{:02X?} -> consumed {} {:?} out {:02X?}", bytes, n, e, out);
        let mut out2 = Vec::new();
        cd.flush(&mut out2);
        if !out2.is_empty() {
            println!("   flush {:02X?}", out2);
        }
    }
}
