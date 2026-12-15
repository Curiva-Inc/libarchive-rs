//! Replay inputs through the C oracle only: crep LOCALE CHARSET from|to best|strict HEX...
use charset_oracle::*;
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    set_locale("C.UTF-8");
    let mut arch = CArchive::new(&a[0]);
    let best = a[3] == "best";
    let c = if a[2] == "from" {
        arch.conv_from(&a[1], best)
    } else {
        arch.conv_to(&a[1], best)
    }
    .unwrap();
    for h in &a[4..] {
        let bytes: Vec<u8> = (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let (r, out) = c.strncat_l(&bytes);
        println!("{:02x?} -> {} {:02x?}", bytes, r, out);
    }
}
