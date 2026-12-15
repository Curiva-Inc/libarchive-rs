// usage: probe_expat 'doc with \n \xNN escapes' ...
fn unesc(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            match b[i + 1] {
                b'n' => {
                    o.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    o.push(b'\r');
                    i += 2;
                }
                b't' => {
                    o.push(b'\t');
                    i += 2;
                }
                b'x' => {
                    o.push(u8::from_str_radix(&s[i + 2..i + 4], 16).unwrap());
                    i += 4;
                }
                _ => {
                    o.push(b[i]);
                    i += 1;
                }
            }
        } else {
            o.push(b[i]);
            i += 1;
        }
    }
    o
}
fn main() {
    for a in std::env::args().skip(1) {
        let d = unesc(&a);
        let o = xml_oracle::parse(&d);
        println!(
            "{:?}\n   err={:?}@{} {:?}",
            a, o.error, o.error_byte, o.events
        );
    }
}
