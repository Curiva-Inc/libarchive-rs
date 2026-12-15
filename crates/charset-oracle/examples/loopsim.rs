//! Emulate archive_strncat_l's iconv loop (skip one byte per error) on real glibc iconv and print each step.
//! loopsim FROM TO HEX...   (one cd; each HEX is one strncat call)
use charset_oracle::*;
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mut cd = Iconv::open(&a[1], &a[0]).unwrap();
    for h in &a[2..] {
        let bytes: Vec<u8> = (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        println!("call {:02x?}", bytes);
        let mut pos = 0;
        let mut out = Vec::new();
        while pos < bytes.len() {
            let mut o = Vec::new();
            let (n, e) = cd.step(&bytes[pos..], &mut o);
            println!("  at {pos}: consumed {n} {e:?} out {o:02x?}");
            out.extend(o);
            pos += n;
            if e == IconvErr::None {
                break;
            }
            out.push(b'?');
            pos += 1;
        }
        println!("  => {:02x?}", out);
    }
}
