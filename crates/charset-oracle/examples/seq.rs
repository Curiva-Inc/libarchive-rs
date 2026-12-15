use charset_oracle::*;
// usage: seq FROM TO hex hex ...  (one cd, successive calls, no flush)
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mut cd = Iconv::open(&a[1], &a[0]).unwrap();
    for h in &a[2..] {
        let bytes: Vec<u8> = (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let mut out = Vec::new();
        let (n, e) = cd.step(&bytes, &mut out);
        println!("{:02X?} -> consumed {} {:?} out {:02X?}", bytes, n, e, out);
    }
}
