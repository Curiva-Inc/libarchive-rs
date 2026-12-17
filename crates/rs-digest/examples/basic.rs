//! Hash a message with several digests, MAC it with HMAC-SHA256 and print the results.
//!
//! Run with `cargo run -p rs-digest --example basic`.

use rs_digest::{Digest, HmacSha256, Md5, Sha1, Sha256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    // One-shot digest, checked against the FIPS 180-4 example.
    let sha256 = Sha256::digest(b"abc");
    assert_eq!(
        hex(&sha256),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // Streaming: new / update / finalize gives the same answer.
    let mut d = Sha256::new();
    d.update(b"a");
    d.update(b"bc");
    assert_eq!(d.finalize(), sha256);

    assert_eq!(hex(&Md5::digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(
        hex(&Sha1::digest(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );

    // RFC 4231 test case 2
    let mac = HmacSha256::mac(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        hex(&mac),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    println!(
        "sha256(\"abc\") = {} (matches FIPS 180-4; md5, sha1, hmac-sha256 checked)",
        hex(&sha256)
    );
}
