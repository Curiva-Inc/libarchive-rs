//! Print names where glibc-via-libarchive and rs-charset disagree on acceptance.
use charset_oracle::*;
fn main() {
    set_locale("C.UTF-8");
    for name in std::env::args().skip(1) {
        for (dir, flag) in [
            ("from", rs_charset::SCONV_FROM_CHARSET),
            ("to", rs_charset::SCONV_TO_CHARSET),
        ] {
            let mut a = CArchive::new("UTF-8");
            let c = if dir == "from" {
                a.conv_from(&name, false)
            } else {
                a.conv_to(&name, false)
            };
            let r = if dir == "from" {
                rs_charset::Converter::new(&name, "UTF-8", flag)
            } else {
                rs_charset::Converter::new("UTF-8", &name, flag)
            };
            if c.is_some() != r.is_some() {
                println!("{dir} {name:?}: C {} Rust {}", c.is_some(), r.is_some());
            }
        }
    }
}
