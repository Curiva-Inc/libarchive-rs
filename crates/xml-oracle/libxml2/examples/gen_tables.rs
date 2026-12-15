// Probes the system libxml2 reader for which code points may start / continue an XML name.
fn ranges(ok: &dyn Fn(u32) -> bool) -> Vec<(u32, u32)> {
    let mut v: Vec<(u32, u32)> = Vec::new();
    for cp in 0x80u32..=0x10FFFF {
        if (0xD800..0xE000).contains(&cp) || !ok(cp) {
            continue;
        }
        match v.last_mut() {
            Some(l) if l.1 + 1 == cp => l.1 = cp,
            _ => v.push((cp, cp)),
        }
    }
    v
}
fn main() {
    let acc = |s: String| xml_oracle_libxml2::parse(s.as_bytes()).rc == 0;
    let start = ranges(&|cp| acc(format!("<{}/>", char::from_u32(cp).unwrap())));
    let cont = ranges(&|cp| acc(format!("<a{}/>", char::from_u32(cp).unwrap())));
    let mut ascii_s = String::new();
    let mut ascii_c = String::new();
    for b in 0u8..0x80 {
        if acc(format!("<{}/>", b as char)) {
            ascii_s.push_str(&format!("{b},"));
        }
        if acc(format!("<a{}/>", b as char)) {
            ascii_c.push_str(&format!("{b},"));
        }
    }
    println!("// ASCII name-start: {ascii_s}\n// ASCII name-char: {ascii_c}");
    println!("pub const XML2_NAME_START: &[(u32, u32)] = &{:?};", start);
    println!("pub const XML2_NAME_CHAR: &[(u32, u32)] = &{:?};", cont);
}
