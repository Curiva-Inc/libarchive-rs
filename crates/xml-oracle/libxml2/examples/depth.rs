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
    for n in [200, 255, 256, 257, 300, 1000, 2000, 5000] {
        println!(
            "libxml2 depth {n}: rc={}",
            xml_oracle_libxml2::parse(&nest(n)).rc
        );
    }
    for (name, len) in [
        ("text", 9_999_000usize),
        ("text", 10_000_001),
        ("text", 20_000_000),
    ] {
        let mut d = b"<a>".to_vec();
        d.extend(std::iter::repeat_n(b'x', len));
        d.extend(b"</a>");
        println!(
            "libxml2 {name} {len}: rc={}",
            xml_oracle_libxml2::parse(&d).rc
        );
    }
    for len in [9_999_000usize, 10_000_001, 20_000_000] {
        let mut d = b"<a b=\"".to_vec();
        d.extend(std::iter::repeat_n(b'x', len));
        d.extend(b"\"/>");
        println!(
            "libxml2 attr {len}: rc={}",
            xml_oracle_libxml2::parse(&d).rc
        );
    }
    for len in [49_990usize, 50_000, 50_001, 100_000] {
        let mut d = b"<".to_vec();
        d.extend(std::iter::repeat_n(b'x', len));
        d.extend(b"/>");
        println!(
            "libxml2 name {len}: rc={}",
            xml_oracle_libxml2::parse(&d).rc
        );
    }
    for len in [9_999_000usize, 10_000_001, 20_000_000] {
        let mut d = b"<a><!--".to_vec();
        d.extend(std::iter::repeat_n(b'x', len));
        d.extend(b"--></a>");
        println!(
            "libxml2 comment {len}: rc={}",
            xml_oracle_libxml2::parse(&d).rc
        );
        let mut d = b"<a><![CDATA[".to_vec();
        d.extend(std::iter::repeat_n(b'x', len));
        d.extend(b"]]></a>");
        println!(
            "libxml2 cdata {len}: rc={}",
            xml_oracle_libxml2::parse(&d).rc
        );
    }
    let mut d = b"<a ".to_vec();
    for i in 0..100_000 {
        d.extend(format!("a{i}=\"1\" ").bytes());
    }
    d.extend(b"/>");
    println!("libxml2 100k attrs rc={}", xml_oracle_libxml2::parse(&d).rc);
}
