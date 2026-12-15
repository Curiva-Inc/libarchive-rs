use rs_charset::*;
#[test]
fn dbg() {
    for seq in [vec![vec![0x85u8], vec![0x65], vec![0x3f]], vec![vec![0xa0u8, 0x65], vec![0x3f]], vec![vec![0xa0u8], vec![0x3f]],vec![vec![0x75u8, 0x3f,0x3f], vec![0x65], vec![0x3f]]] {
        let mut c = Converter::new("CP1258", "ANSI_X3.4-1968", SCONV_FROM_CHARSET | SCONV_BEST_EFFORT).unwrap();
        for inp in seq {
            let mut out = Vec::new();
            let r = c.convert(&inp, &mut out);
            println!("{:02x?} -> {:?} {:02x?}", inp, r, out);
        }
        println!();
    }
}
