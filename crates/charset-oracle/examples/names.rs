use charset_oracle::*;
fn main() {
    for n in std::env::args().skip(1) {
        println!("{:?}: {}", n, Iconv::open("UTF-8", &n).is_some());
    }
}
