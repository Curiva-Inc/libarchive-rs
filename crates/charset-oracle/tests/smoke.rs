use charset_oracle::*;

#[test]
fn iconv_and_c_oracle_smoke() {
    let mut cd = Iconv::open("UTF-8", "CP437").unwrap();
    let mut out = Vec::new();
    let (n, e) = cd.step(&[0x41, 0x82, 0xe1], &mut out);
    assert_eq!((n, e), (3, IconvErr::None));
    assert_eq!(String::from_utf8(out).unwrap(), "A\u{e9}\u{df}");

    let mut a = CArchive::new("UTF-8");
    let c = a.conv_from("CP437", false).expect("conv");
    let (r, v) = c.strncat_l(&[0x41, 0x82]);
    assert_eq!(r, 0);
    assert_eq!(v, "A\u{e9}".as_bytes());
    let c = a.conv_to("US-ASCII", false).expect("conv");
    let (r, v) = c.strncat_l("a\u{e9}b".as_bytes());
    assert_eq!((r, v), (-1, b"a??b".to_vec()));
}
