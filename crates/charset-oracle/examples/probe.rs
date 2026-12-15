use charset_oracle::*;
fn dec(from: &str, bytes: &[u8]) -> String {
    let mut cd = Iconv::open("UTF-32BE", from).unwrap();
    let mut out = Vec::new();
    let (n, e) = cd.step(bytes, &mut out);
    let cps: Vec<String> = out
        .chunks(4)
        .map(|c| format!("{:X}", u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
        .collect();
    format!("{:02X?} -> consumed {} {:?} cps {:?}", bytes, n, e, cps)
}
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let from = &a[0];
    for h in &a[1..] {
        let bytes: Vec<u8> = (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        println!("{}", dec(from, &bytes));
    }
}
