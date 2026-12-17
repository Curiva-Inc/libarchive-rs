//! Convert a file name between UTF-8 and a few legacy code pages and print the encoded bytes.
//!
//! Run with `cargo run -p rs-charset --example basic`.

use rs_charset::{ConvStatus, Converter, SCONV_FROM_CHARSET, SCONV_TO_CHARSET};

fn hex(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn main() {
    let name = "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}"; // "Привет"

    for (charset, expected) in [
        ("CP1251", &b"\xcf\xf0\xe8\xe2\xe5\xf2"[..]),
        ("KOI8-R", &b"\xf0\xd2\xc9\xd7\xc5\xd4"[..]),
    ] {
        // Write side: UTF-8 -> archive charset.
        let mut enc = Converter::new("UTF-8", charset, SCONV_TO_CHARSET).expect("converter");
        let mut bytes = Vec::new();
        assert_eq!(
            enc.convert(name.as_bytes(), &mut bytes),
            Ok(ConvStatus::Complete)
        );
        assert_eq!(bytes, expected);

        // Read side: archive charset -> UTF-8.
        let mut dec = Converter::new(charset, "UTF-8", SCONV_FROM_CHARSET).expect("converter");
        let mut back = Vec::new();
        assert_eq!(dec.convert(&bytes, &mut back), Ok(ConvStatus::Complete));
        assert_eq!(back, name.as_bytes());

        println!(
            "charset: {name} <-> {charset} [{}] (round trip ok)",
            hex(&bytes)
        );
    }

    // Bytes that are not valid in the source charset are replaced, and the status says so.
    let mut dec = Converter::new("UTF-8", "UTF-8", SCONV_FROM_CHARSET).unwrap();
    let mut out = Vec::new();
    assert_eq!(dec.convert(b"bad\xff", &mut out), Ok(ConvStatus::Replaced));
}
