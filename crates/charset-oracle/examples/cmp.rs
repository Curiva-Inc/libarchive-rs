//! Run inputs through C oracle and rs-charset: cmp LOCALE CHARSET from|to best|strict HEX...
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
    let flags = if a[2] == "from" {
        rs_charset::SCONV_FROM_CHARSET
    } else {
        rs_charset::SCONV_TO_CHARSET
    } | if best {
        rs_charset::SCONV_BEST_EFFORT
    } else {
        0
    };
    let mut rs = if a[2] == "from" {
        rs_charset::Converter::new(&a[1], &a[0], flags)
    } else {
        rs_charset::Converter::new(&a[0], &a[1], flags)
    }
    .unwrap();
    for h in &a[4..] {
        let bytes: Vec<u8> = (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let (r, out) = c.strncat_l(&bytes);
        let mut ro = Vec::new();
        let rr = rs.convert(&bytes, &mut ro);
        println!(
            "{:02x?}\n  C  {} {:02x?}\n  RS {:?} {:02x?}",
            bytes, r, out, rr, ro
        );
    }
}
