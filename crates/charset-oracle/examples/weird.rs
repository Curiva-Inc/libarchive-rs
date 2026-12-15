use charset_oracle::*;
fn main() {
    let names = [
        "SJIS",
        "CP932",
        "EUC-JP",
        "EUC-KR",
        "UHC",
        "EUC-CN",
        "GBK",
        "GB18030",
        "BIG5",
        "BIG5HKSCS",
        "ISO-8859-1",
        "IBM437",
        "CP1255",
        "CP1258",
        "TIS-620",
        "IBM874",
        "UTF-8",
        "UTF-16LE",
        "UTF-32LE",
        "UCS-2",
        "UCS-4",
    ];
    for n in names {
        let mut cd = Iconv::open("UTF-32BE", n).unwrap();
        let mut count = 0;
        let mut ex = vec![];
        for len in 1..=2usize {
            let total: usize = 1 << (8 * len);
            for v in 0..total {
                let mut b = vec![];
                for i in 0..len {
                    b.push(((v >> (8 * (len - 1 - i))) & 0xff) as u8);
                }
                cd.reset();
                let mut out = Vec::new();
                let (c, e) = cd.step(&b, &mut out);
                if c > 0 && e != IconvErr::None && c == len {
                    count += 1;
                    if ex.len() < 6 {
                        ex.push(format!("{:02x?}", b));
                    }
                }
            }
        }
        println!("{n}: {count} {:?}", ex);
    }
}
