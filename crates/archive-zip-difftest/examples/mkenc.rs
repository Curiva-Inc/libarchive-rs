use archive_oracle::*;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let e = vec![EntrySpec::file("a.txt", b"hello hello hello hello\n")];
    let mut w = WriteOptions::new("zip")
        .option(&format!("zip:encryption={}", a[1]))
        .option(&format!("zip:compression={}", a[2]));
    w.passphrase = Some("secret".into());
    w.bytes_in_last_block = Some(1);
    std::fs::write(&a[3], write_archive(&e, &w).bytes).unwrap();
}
